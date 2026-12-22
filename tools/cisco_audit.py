#!/usr/bin/env python3
"""Offline Cisco IOS / IOS-XE router & switch security hardening auditor.

Audits running configs or Packet Tracer CLI paste scripts against CIS Cisco IOS
Benchmark & CCNA security controls before deployment or publication.

Usage examples:
  python tools/cisco_audit.py labs/01-two-site-ospf/configs/R1.txt
  python tools/cisco_audit.py labs/01-two-site-ospf/configs/R1.txt --overlay labs/01-two-site-ospf/security/hardening-R1.txt
  python tools/cisco_audit.py labs/02-vlan-router-on-a-stick/configs/SW.txt --role switch --fix
  python tools/cisco_audit.py R1.txt --overlay hardening-R1.txt --md report.md --sarif report.sarif --fail-on high
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Tuple

SEVERITY_RANK = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0}
SEVERITY_PENALTY = {"CRITICAL": 18, "HIGH": 11, "MEDIUM": 6, "LOW": 2, "INFO": 0}
WEAK_PASSWORDS = {
    "cisco",
    "class",
    "admin",
    "password",
    "root",
    "enable",
    "1234",
    "12345",
    "123456",
    "qwerty",
    "lab",
    "test",
}


@dataclass
class Finding:
    control_id: str
    title: str
    severity: str
    status: str  # PASS | FAIL | WARN
    category: str
    detail: str
    remediation: str = ""


@dataclass
class ParsedConfig:
    hostname: str = "UNKNOWN"
    role: str = "router"
    global_lines: List[str] = field(default_factory=list)
    sections: Dict[str, List[str]] = field(default_factory=dict)
    raw_sources: List[str] = field(default_factory=list)


@dataclass
class AuditReport:
    target: str
    hostname: str
    role: str
    score: int
    grade: str
    passed: int
    failed: int
    warned: int
    findings: List[Finding]
    remediation_cli: List[str]


SECTION_STARTERS = (
    "interface ",
    "line ",
    "router ",
    "ip access-list ",
    "vlan ",
    "ip dhcp pool ",
)

SKIP_EXEC_PREFIXES = (
    "enable",
    "configure terminal",
    "conf t",
    "end",
    "write memory",
    "wr",
    "copy running-config startup-config",
)


def _normalize_line(line: str) -> str:
    return line.rstrip("\r\n")


def _merge_section_line(existing: List[str], new_line: str) -> None:
    """Merge an overlay command into an existing config block cleanly."""
    low = new_line.strip().lower()
    if low == "exit":
        return

    # Commands where a newer setting supersedes an older one in the same block
    override_prefixes = (
        "transport input ",
        "exec-timeout ",
        "access-class ",
        "switchport mode ",
        "switchport trunk native vlan ",
        "switchport trunk allowed vlan ",
        "ip address ",
        "description ",
    )
    for pref in override_prefixes:
        if low.startswith(pref):
            existing[:] = [ln for ln in existing if not ln.strip().lower().startswith(pref)]
            existing.append(new_line.strip())
            return

    if low in ("login", "login local"):
        existing[:] = [ln for ln in existing if ln.strip().lower() not in ("login", "login local")]
        existing.append(new_line.strip())
        return

    if low.startswith("no "):
        target = low[3:].strip()
        existing[:] = [ln for ln in existing if ln.strip().lower() != target]

    if new_line.strip() not in existing:
        existing.append(new_line.strip())


def _merge_global_line(existing: List[str], new_line: str) -> None:
    """Merge an overlay global command on top of a base config."""
    stripped = new_line.strip()
    low = stripped.lower()

    singleton_prefixes = (
        "hostname ",
        "enable secret ",
        "enable password ",
        "security passwords min-length ",
        "ip domain-name ",
        "ip domain name ",
        "ip ssh version ",
        "ip ssh time-out ",
        "ip ssh authentication-retries ",
        "login block-for ",
        "banner motd ",
        "banner login ",
        "logging buffered ",
    )
    for pref in singleton_prefixes:
        if low.startswith(pref):
            existing[:] = [ln for ln in existing if not ln.lower().startswith(pref)]
            existing.append(stripped)
            return

    if low.startswith("no "):
        target = low[3:].strip()
        existing[:] = [ln for ln in existing if ln.lower() != target]

    if stripped not in existing:
        existing.append(stripped)


def parse_cisco_configs(paths: List[Path], role_override: str = "auto") -> ParsedConfig:
    """Parse one or more Cisco IOS config files (base + optional hardening overlays)."""
    cfg = ParsedConfig(raw_sources=[str(p) for p in paths])

    for path in paths:
        text = path.read_text(encoding="utf-8", errors="replace")
        current_section: Optional[str] = None

        for raw in text.splitlines():
            line = _normalize_line(raw)
            stripped = line.strip()
            if not stripped or stripped.startswith("!"):
                continue

            low = stripped.lower()
            if low in SKIP_EXEC_PREFIXES:
                current_section = None
                continue

            if low == "exit":
                current_section = None
                continue

            is_indented = len(line) > len(line.lstrip(" \t"))
            starts_section = any(low.startswith(pref) for pref in SECTION_STARTERS)

            if starts_section and not is_indented:
                current_section = stripped
                cfg.sections.setdefault(current_section, [])
                continue

            if current_section is not None and (is_indented or not starts_section):
                # In Packet Tracer paste scripts, lines inside blocks may be indented by 1+ spaces
                if is_indented:
                    _merge_section_line(cfg.sections[current_section], stripped)
                    continue
                # Non-indented line outside a block closes current section
                current_section = None

            _merge_global_line(cfg.global_lines, stripped)

    for ln in cfg.global_lines:
        m = re.match(r"^hostname\s+(\S+)", ln, re.IGNORECASE)
        if m:
            cfg.hostname = m.group(1)

    if role_override in ("router", "switch"):
        cfg.role = role_override
    else:
        cfg.role = detect_role(cfg)

    return cfg


def detect_role(cfg: ParsedConfig) -> str:
    """Infer whether a config belongs to a router or a Layer 2 switch."""
    section_keys = [k.lower() for k in cfg.sections]
    all_section_lines = [ln.lower() for lines in cfg.sections.values() for ln in lines]
    all_global = [ln.lower() for ln in cfg.global_lines]

    switch_signals = (
        any(k.startswith("vlan ") for k in section_keys)
        or any(ln.startswith("switchport") for ln in all_section_lines)
        or any(ln.startswith("spanning-tree") for ln in all_global + all_section_lines)
        or any(ln.startswith("ip dhcp snooping") for ln in all_global)
    )
    router_signals = (
        any(k.startswith("router ") for k in section_keys)
        or any(k.startswith("ip dhcp pool ") for k in section_keys)
        or any("encapsulation dot1q" in ln for ln in all_section_lines)
        or any(ln.startswith("ip route ") for ln in all_global)
    )
    if switch_signals and not router_signals:
        return "switch"
    return "router"


def _has_global(cfg: ParsedConfig, pattern: str) -> Optional[re.Match[str]]:
    rx = re.compile(pattern, re.IGNORECASE)
    for ln in cfg.global_lines:
        m = rx.search(ln)
        if m:
            return m
    return None


def _vty_sections(cfg: ParsedConfig) -> List[Tuple[str, List[str]]]:
    return [(k, v) for k, v in cfg.sections.items() if k.lower().startswith("line vty")]


def _console_sections(cfg: ParsedConfig) -> List[Tuple[str, List[str]]]:
    return [(k, v) for k, v in cfg.sections.items() if k.lower().startswith("line con")]


def _interface_sections(cfg: ParsedConfig) -> List[Tuple[str, List[str]]]:
    return [(k, v) for k, v in cfg.sections.items() if k.lower().startswith("interface ")]


def audit_config(cfg: ParsedConfig, target_label: str) -> AuditReport:
    """Run CIS & CCNA hardening controls against a parsed Cisco IOS configuration."""
    findings: List[Finding] = []
    remediations: List[str] = []

    def record(
        control_id: str,
        title: str,
        severity: str,
        status: str,
        category: str,
        detail: str,
        remediation: str = "",
    ) -> None:
        findings.append(Finding(control_id, title, severity, status, category, detail, remediation))
        if status != "PASS" and remediation:
            remediations.append(f"! [{control_id}] {title}\n{remediation}")

    # 1. Enable secret & weak/plain enable password
    plain_enable = _has_global(cfg, r"^enable\s+password\b")
    secret_match = _has_global(cfg, r"^enable\s+secret\s+(?:(\d)\s+)?(\S+)")
    if plain_enable:
        record(
            "IOS-AUTH-001",
            "Strong enable secret (no plain enable password)",
            "CRITICAL",
            "FAIL",
            "Authentication",
            "Plaintext 'enable password' detected instead of 'enable secret'.",
            "no enable password\nenable secret <StrongSecret!2026>",
        )
    elif not secret_match:
        record(
            "IOS-AUTH-001",
            "Strong enable secret (no plain enable password)",
            "CRITICAL",
            "FAIL",
            "Authentication",
            "No 'enable secret' configured to protect privileged EXEC mode.",
            "enable secret <StrongSecret!2026>",
        )
    else:
        enc_type = secret_match.group(1)
        val = secret_match.group(2)
        if enc_type is None and (val.lower() in WEAK_PASSWORDS or len(val) < 8):
            record(
                "IOS-AUTH-001",
                "Strong enable secret (no plain enable password)",
                "CRITICAL",
                "FAIL",
                "Authentication",
                f"Weak/default 'enable secret' configured (length {len(val)}).",
                "enable secret <StrongSecret!2026>",
            )
        else:
            record(
                "IOS-AUTH-001",
                "Strong enable secret (no plain enable password)",
                "CRITICAL",
                "PASS",
                "Authentication",
                "Strong/hashed 'enable secret' configured.",
            )

    # 2. service password-encryption
    if _has_global(cfg, r"^service\s+password-encryption\b"):
        record(
            "IOS-AUTH-002",
            "Password encryption service enabled",
            "HIGH",
            "PASS",
            "Authentication",
            "'service password-encryption' is enabled.",
        )
    else:
        record(
            "IOS-AUTH-002",
            "Password encryption service enabled",
            "HIGH",
            "FAIL",
            "Authentication",
            "'service password-encryption' is missing; line/user passwords may appear in cleartext.",
            "service password-encryption",
        )

    # 3. Minimum password length
    minlen = _has_global(cfg, r"^security\s+passwords\s+min-length\s+(\d+)")
    if minlen and int(minlen.group(1)) >= 8:
        record(
            "IOS-AUTH-003",
            "Minimum password length policy (>= 8)",
            "MEDIUM",
            "PASS",
            "Authentication",
            f"Minimum password length set to {minlen.group(1)}.",
        )
    else:
        record(
            "IOS-AUTH-003",
            "Minimum password length policy (>= 8)",
            "MEDIUM",
            "FAIL",
            "Authentication",
            "No 'security passwords min-length' >= 8 policy found.",
            "security passwords min-length 10",
        )

    # 4. Named local user with secret (not plain password)
    user_secret = _has_global(cfg, r"^username\s+\S+.*\bsecret\s+\S+")
    user_plain = _has_global(cfg, r"^username\s+\S+.*\bpassword\s+\S+")
    if user_secret and not user_plain:
        record(
            "IOS-AUTH-004",
            "Per-user local account with hashed secret",
            "HIGH",
            "PASS",
            "Authentication",
            "Named local user configured with 'secret'.",
        )
    elif user_plain:
        record(
            "IOS-AUTH-004",
            "Per-user local account with hashed secret",
            "HIGH",
            "FAIL",
            "Authentication",
            "Local username uses weak 'password' instead of 'secret'.",
            "username admin privilege 15 secret <StrongAdmin!2026>",
        )
    else:
        record(
            "IOS-AUTH-004",
            "Per-user local account with hashed secret",
            "HIGH",
            "FAIL",
            "Authentication",
            "No named local administrator account configured.",
            "username admin privilege 15 secret <StrongAdmin!2026>",
        )

    # 5. Brute-force protection
    if _has_global(cfg, r"^login\s+block-for\s+\d+\s+attempts\s+\d+\s+within\s+\d+"):
        record(
            "IOS-AUTH-005",
            "Login brute-force throttling (login block-for)",
            "HIGH",
            "PASS",
            "Authentication",
            "Brute-force throttling configured via 'login block-for'.",
        )
    else:
        record(
            "IOS-AUTH-005",
            "Login brute-force throttling (login block-for)",
            "HIGH",
            "FAIL",
            "Authentication",
            "Missing 'login block-for' brute-force protection.",
            "login block-for 120 attempts 3 within 60",
        )

    # 6. SSHv2 configuration
    has_domain = bool(_has_global(cfg, r"^ip\s+domain[- ]name\s+\S+"))
    has_ssh2 = bool(_has_global(cfg, r"^ip\s+ssh\s+version\s+2\b"))
    rsa_match = _has_global(cfg, r"crypto\s+key\s+generate\s+rsa.*modulus\s+(\d+)")
    weak_rsa = bool(rsa_match and int(rsa_match.group(1)) < 2048)
    if has_domain and has_ssh2 and not weak_rsa:
        record(
            "IOS-MGMT-001",
            "SSH version 2 enabled with domain & strong RSA key",
            "CRITICAL",
            "PASS",
            "Management Plane",
            "SSHv2 and IP domain name are configured (RSA >= 2048).",
        )
    else:
        missing = []
        if not has_domain:
            missing.append("ip domain-name")
        if not has_ssh2:
            missing.append("ip ssh version 2")
        if weak_rsa:
            missing.append(f"RSA modulus {rsa_match.group(1)} < 2048")
        record(
            "IOS-MGMT-001",
            "SSH version 2 enabled with domain & strong RSA key",
            "CRITICAL",
            "FAIL",
            "Management Plane",
            f"Incomplete SSHv2 configuration ({', '.join(missing)}).",
            "ip domain-name lab.local\ncrypto key generate rsa general-keys modulus 2048\nip ssh version 2\nip ssh time-out 60\nip ssh authentication-retries 3",
        )

    # 7. VTY transport input ssh (no Telnet)
    vtys = _vty_sections(cfg)
    if not vtys:
        record(
            "IOS-MGMT-002",
            "VTY lines enforce SSH only (Telnet disabled)",
            "CRITICAL",
            "FAIL",
            "Management Plane",
            "No 'line vty' section explicitly restricts remote transport to SSH.",
            "line vty 0 4\n transport input ssh\n exit",
        )
    else:
        bad_vty = []
        for name, lines in vtys:
            transports = [ln.lower() for ln in lines if ln.lower().startswith("transport input ")]
            if not transports or any("telnet" in t or "all" in t for t in transports) or not any(
                t in ("transport input ssh", "transport input none") for t in transports
            ):
                bad_vty.append(name)
        if bad_vty:
            record(
                "IOS-MGMT-002",
                "VTY lines enforce SSH only (Telnet disabled)",
                "CRITICAL",
                "FAIL",
                "Management Plane",
                f"Cleartext Telnet or unrestricted transport allowed on: {', '.join(bad_vty)}.",
                "line vty 0 4\n transport input ssh\n exit",
            )
        else:
            record(
                "IOS-MGMT-002",
                "VTY lines enforce SSH only (Telnet disabled)",
                "CRITICAL",
                "PASS",
                "Management Plane",
                "All configured VTY blocks restrict transport to SSH/none.",
            )

    # 8. VTY login local / AAA
    has_aaa = bool(_has_global(cfg, r"^aaa\s+new-model\b"))
    if vtys and (
        has_aaa
        or all(any(ln.lower() == "login local" for ln in lines) for _, lines in vtys)
    ):
        record(
            "IOS-MGMT-003",
            "VTY uses local/AAA authentication (no shared line password)",
            "HIGH",
            "PASS",
            "Management Plane",
            "VTY lines authenticate via 'login local' or AAA.",
        )
    else:
        record(
            "IOS-MGMT-003",
            "VTY uses local/AAA authentication (no shared line password)",
            "HIGH",
            "FAIL",
            "Management Plane",
            "VTY lines do not enforce 'login local' or AAA.",
            "line vty 0 4\n login local\n exit",
        )

    # 9. VTY access-class ACL
    if vtys and all(
        any(re.match(r"^access-class\s+\S+\s+in\b", ln, re.IGNORECASE) for ln in lines)
        for _, lines in vtys
    ):
        record(
            "IOS-MGMT-004",
            "VTY restricted by management ACL (access-class)",
            "HIGH",
            "PASS",
            "Management Plane",
            "Inbound 'access-class' ACL applied on all VTY lines.",
        )
    else:
        record(
            "IOS-MGMT-004",
            "VTY restricted by management ACL (access-class)",
            "HIGH",
            "FAIL",
            "Management Plane",
            "VTY lines are not restricted to management subnets via 'access-class <ACL> in'.",
            "ip access-list standard MGMT-ONLY\n permit 192.168.10.0 0.0.0.63\n deny any log\n exit\nline vty 0 4\n access-class MGMT-ONLY in\n exit",
        )

    # 10. Idle exec-timeout on console and VTY
    consoles = _console_sections(cfg)

    def _has_valid_timeout(lines: List[str]) -> bool:
        for ln in lines:
            m = re.match(r"^exec-timeout\s+(\d+)(?:\s+(\d+))?", ln, re.IGNORECASE)
            if m:
                mins = int(m.group(1))
                secs = int(m.group(2) or 0)
                total = mins * 60 + secs
                return 0 < total <= 900
        return False

    con_ok = bool(consoles) and all(_has_valid_timeout(lines) for _, lines in consoles)
    vty_ok = bool(vtys) and all(_has_valid_timeout(lines) for _, lines in vtys)
    if con_ok and vty_ok:
        record(
            "IOS-MGMT-005",
            "Idle session timeout (exec-timeout <= 15m) on console & VTY",
            "MEDIUM",
            "PASS",
            "Management Plane",
            "Valid 'exec-timeout' configured on both console and VTY lines.",
        )
    else:
        missing_lines = []
        if not con_ok:
            missing_lines.append("console")
        if not vty_ok:
            missing_lines.append("vty")
        record(
            "IOS-MGMT-005",
            "Idle session timeout (exec-timeout <= 15m) on console & VTY",
            "MEDIUM",
            "FAIL",
            "Management Plane",
            f"Missing or disabled exec-timeout on: {', '.join(missing_lines)}.",
            "line console 0\n exec-timeout 5 0\n logging synchronous\n exit\nline vty 0 4\n exec-timeout 5 0\n exit",
        )

    # 11. Login banner without info leakage
    banner = _has_global(cfg, r"^banner\s+(motd|login)\s+(.+)")
    if not banner:
        record(
            "IOS-MGMT-006",
            "Legal warning banner (no version leakage)",
            "LOW",
            "FAIL",
            "Management Plane",
            "No 'banner motd' or 'banner login' configured.",
            "banner motd #Authorized access only. Activity is monitored and logged.#",
        )
    elif re.search(r"\b(cisco|ios|isr\d+|catalyst|2960|version)\b", banner.group(2), re.IGNORECASE):
        record(
            "IOS-MGMT-006",
            "Legal warning banner (no version leakage)",
            "LOW",
            "FAIL",
            "Management Plane",
            "Banner exposes vendor/model/IOS details.",
            "banner motd #Authorized access only. Activity is monitored and logged.#",
        )
    else:
        record(
            "IOS-MGMT-006",
            "Legal warning banner (no version leakage)",
            "LOW",
            "PASS",
            "Management Plane",
            "Legal warning banner present without vendor/version leakage.",
        )

    # 12. Unnecessary/insecure HTTP server check
    if _has_global(cfg, r"^ip\s+http\s+server\b") and not _has_global(cfg, r"^no\s+ip\s+http\s+server\b"):
        record(
            "IOS-SVC-001",
            "Disable insecure HTTP management server",
            "HIGH",
            "FAIL",
            "Services",
            "Plaintext 'ip http server' is explicitly enabled.",
            "no ip http server",
        )
    else:
        record(
            "IOS-SVC-001",
            "Disable insecure HTTP management server",
            "HIGH",
            "PASS",
            "Services",
            "Plaintext HTTP server is not enabled.",
        )

    # 13. Logging & timestamps
    has_ts = bool(_has_global(cfg, r"^service\s+timestamps\s+log\s+datetime"))
    has_log = bool(_has_global(cfg, r"^logging\s+(buffered|host)\b"))
    if has_ts and has_log:
        record(
            "IOS-LOG-001",
            "Security logging & datetime timestamps enabled",
            "MEDIUM",
            "PASS",
            "Logging & Telemetry",
            "Log timestamps and buffered/remote logging are configured.",
        )
    else:
        record(
            "IOS-LOG-001",
            "Security logging & datetime timestamps enabled",
            "MEDIUM",
            "FAIL",
            "Logging & Telemetry",
            "Missing 'service timestamps log datetime msec' and/or 'logging buffered' / 'logging host'.",
            "service timestamps log datetime msec\nlogging buffered 16384",
        )

    # 14. Routing Plane Checks (only if OSPF is configured)
    ospf_sections = [(k, v) for k, v in cfg.sections.items() if k.lower().startswith("router ospf")]
    if ospf_sections:
        intf_lines = [ln.lower() for _, lines in _interface_sections(cfg) for ln in lines]
        ospf_lines = [ln.lower() for _, lines in ospf_sections for ln in lines]
        has_ospf_auth = (
            any("ip ospf authentication message-digest" in ln for ln in intf_lines)
            and any("ip ospf message-digest-key" in ln for ln in intf_lines)
        ) or any("authentication message-digest" in ln for ln in ospf_lines)

        if has_ospf_auth:
            record(
                "IOS-RTG-001",
                "OSPF neighbor authentication enabled",
                "HIGH",
                "PASS",
                "Routing Plane",
                "OSPF message-digest authentication is configured.",
            )
        else:
            record(
                "IOS-RTG-001",
                "OSPF neighbor authentication enabled",
                "HIGH",
                "FAIL",
                "Routing Plane",
                "OSPF runs without message-digest authentication (vulnerable to rogue route injection).",
                "interface <OSPF-Link>\n ip ospf authentication message-digest\n ip ospf message-digest-key 1 md5 <StrongOspfKey!>\n exit",
            )

        has_passive = any(ln.startswith("passive-interface") for ln in ospf_lines)
        if has_passive:
            record(
                "IOS-RTG-002",
                "OSPF passive-interface configured on LANs",
                "MEDIUM",
                "PASS",
                "Routing Plane",
                "OSPF passive-interface suppresses unnecessary hellos on LAN segments.",
            )
        else:
            record(
                "IOS-RTG-002",
                "OSPF passive-interface configured on LANs",
                "MEDIUM",
                "FAIL",
                "Routing Plane",
                "No 'passive-interface' configured under OSPF.",
                "router ospf 1\n passive-interface <LAN-Interface>\n exit",
            )

    # 15. Switch Layer 2 Security Checks (when role == switch)
    if cfg.role == "switch":
        interfaces = _interface_sections(cfg)
        access_ports = [
            (name, lines)
            for name, lines in interfaces
            if any(ln.lower() == "switchport mode access" for ln in lines)
            and not any(ln.lower() == "shutdown" for ln in lines)
        ]
        trunk_ports = [
            (name, lines)
            for name, lines in interfaces
            if any(ln.lower() == "switchport mode trunk" for ln in lines)
            and not any(ln.lower() == "shutdown" for ln in lines)
        ]

        # L2-001: Port security on active access ports
        if access_ports and all(
            any(ln.lower().startswith("switchport port-security") for ln in lines)
            for _, lines in access_ports
        ):
            record(
                "IOS-L2-001",
                "Port Security enabled on active access ports",
                "HIGH",
                "PASS",
                "Layer 2 Security",
                f"Port security configured across all {len(access_ports)} active access port(s).",
            )
        else:
            record(
                "IOS-L2-001",
                "Port Security enabled on active access ports",
                "HIGH",
                "FAIL",
                "Layer 2 Security",
                "Active access ports are missing 'switchport port-security' (MAC flooding / spoofing risk).",
                "interface range FastEthernet0/1 - 2\n switchport port-security\n switchport port-security maximum 2\n switchport port-security violation restrict\n switchport port-security mac-address sticky\n exit",
            )

        # L2-002: DTP disabled (switchport nonegotiate)
        active_l2 = access_ports + trunk_ports
        if active_l2 and all(
            any(ln.lower() == "switchport nonegotiate" for ln in lines)
            for _, lines in active_l2
        ):
            record(
                "IOS-L2-002",
                "Dynamic Trunking Protocol disabled (switchport nonegotiate)",
                "MEDIUM",
                "PASS",
                "Layer 2 Security",
                "DTP negotiation disabled on active switchports.",
            )
        else:
            record(
                "IOS-L2-002",
                "Dynamic Trunking Protocol disabled (switchport nonegotiate)",
                "MEDIUM",
                "FAIL",
                "Layer 2 Security",
                "Missing 'switchport nonegotiate' on switchports (VLAN hopping via DTP risk).",
                "interface <Switchport>\n switchport nonegotiate\n exit",
            )

        # L2-003: BPDU Guard
        global_bpdu = bool(_has_global(cfg, r"^spanning-tree\s+portfast\s+bpduguard\s+default\b"))
        per_port_bpdu = bool(access_ports) and all(
            any(ln.lower() == "spanning-tree bpduguard enable" for ln in lines)
            for _, lines in access_ports
        )
        if global_bpdu or per_port_bpdu:
            record(
                "IOS-L2-003",
                "STP BPDU Guard enabled for edge ports",
                "HIGH",
                "PASS",
                "Layer 2 Security",
                "BPDU Guard protects access ports from rogue switches.",
            )
        else:
            record(
                "IOS-L2-003",
                "STP BPDU Guard enabled for edge ports",
                "HIGH",
                "FAIL",
                "Layer 2 Security",
                "BPDU Guard is not enabled globally or on access ports.",
                "spanning-tree portfast default\nspanning-tree portfast bpduguard default",
            )

        # L2-004: DHCP Snooping + trusted uplink
        has_snooping = bool(_has_global(cfg, r"^ip\s+dhcp\s+snooping\b"))
        has_snooping_vlan = bool(_has_global(cfg, r"^ip\s+dhcp\s+snooping\s+vlan\s+\S+"))
        has_snooping_trust = any(
            any(ln.lower() == "ip dhcp snooping trust" for ln in lines)
            for _, lines in trunk_ports
        )
        if has_snooping and has_snooping_vlan and (not trunk_ports or has_snooping_trust):
            record(
                "IOS-L2-004",
                "DHCP Snooping enabled with trusted uplink",
                "HIGH",
                "PASS",
                "Layer 2 Security",
                "DHCP snooping is active on VLANs with trusted uplink port(s).",
            )
        else:
            record(
                "IOS-L2-004",
                "DHCP Snooping enabled with trusted uplink",
                "HIGH",
                "FAIL",
                "Layer 2 Security",
                "Missing DHCP Snooping global/VLAN config or uplink 'ip dhcp snooping trust' (rogue DHCP risk).",
                "ip dhcp snooping\nip dhcp snooping vlan 10,20\nno ip dhcp snooping information option\ninterface GigabitEthernet0/1\n ip dhcp snooping trust\n exit",
            )

        # L2-005: Dynamic ARP Inspection (DAI)
        has_dai = bool(_has_global(cfg, r"^ip\s+arp\s+inspection\s+vlan\s+\S+"))
        has_dai_trust = any(
            any(ln.lower() == "ip arp inspection trust" for ln in lines)
            for _, lines in trunk_ports
        )
        if has_dai and (not trunk_ports or has_dai_trust):
            record(
                "IOS-L2-005",
                "Dynamic ARP Inspection (DAI) enabled",
                "MEDIUM",
                "PASS",
                "Layer 2 Security",
                "DAI protects VLANs against ARP spoofing / MitM.",
            )
        else:
            record(
                "IOS-L2-005",
                "Dynamic ARP Inspection (DAI) enabled",
                "MEDIUM",
                "FAIL",
                "Layer 2 Security",
                "Dynamic ARP Inspection (DAI) is not configured on VLANs/uplinks.",
                "ip arp inspection vlan 10,20\ninterface GigabitEthernet0/1\n ip arp inspection trust\n exit",
            )

        # L2-006: Trunk native VLAN != 1 and allowed VLAN pruning
        if trunk_ports:
            bad_trunks = []
            for name, lines in trunk_ports:
                has_allowed = any(ln.lower().startswith("switchport trunk allowed vlan ") for ln in lines)
                native_m = next(
                    (re.match(r"^switchport\s+trunk\s+native\s+vlan\s+(\d+)", ln, re.IGNORECASE) for ln in lines if ln.lower().startswith("switchport trunk native vlan ")),
                    None,
                )
                non_default_native = bool(native_m and int(native_m.group(1)) != 1)
                if not (has_allowed and non_default_native):
                    bad_trunks.append(name)
            if not bad_trunks:
                record(
                    "IOS-L2-006",
                    "Trunk ports prune VLANs and move native VLAN off VLAN 1",
                    "MEDIUM",
                    "PASS",
                    "Layer 2 Security",
                    "Trunk ports restrict allowed VLANs and use a non-default native VLAN.",
                )
            else:
                record(
                    "IOS-L2-006",
                    "Trunk ports prune VLANs and move native VLAN off VLAN 1",
                    "MEDIUM",
                    "FAIL",
                    "Layer 2 Security",
                    f"Trunk port(s) missing VLAN pruning or still using default native VLAN 1: {', '.join(bad_trunks)}.",
                    "vlan 99\n name NATIVE_UNUSED\n exit\ninterface GigabitEthernet0/1\n switchport trunk native vlan 99\n switchport trunk allowed vlan 10,20\n exit",
                )

    # Calculate weighted score
    score = 100
    has_critical_fail = False
    for f in findings:
        if f.status == "FAIL":
            score -= SEVERITY_PENALTY.get(f.severity, 5)
            if f.severity == "CRITICAL":
                has_critical_fail = True
    score = max(0, min(100, score))

    if has_critical_fail and score >= 70:
        score = 69

    if score >= 90:
        grade = "A"
    elif score >= 80:
        grade = "B"
    elif score >= 70:
        grade = "C"
    elif score >= 55:
        grade = "D"
    else:
        grade = "F"

    passed = sum(1 for f in findings if f.status == "PASS")
    failed = sum(1 for f in findings if f.status == "FAIL")
    warned = sum(1 for f in findings if f.status == "WARN")

    return AuditReport(
        target=target_label,
        hostname=cfg.hostname,
        role=cfg.role,
        score=score,
        grade=grade,
        passed=passed,
        failed=failed,
        warned=warned,
        findings=findings,
        remediation_cli=remediations,
    )


def format_terminal(report: AuditReport, show_fix: bool = False) -> str:
    lines = [
        f"Cisco IOS Security Audit :: {report.hostname} ({report.role.upper()})",
        f"Target : {report.target}",
        f"Score  : {report.score}/100  |  Grade: {report.grade}  |  PASS: {report.passed}  FAIL: {report.failed}",
        "-" * 92,
        f"{'STATUS':<7} {'SEV':<9} {'CONTROL':<13} {'CHECK':<42} DETAIL",
        "-" * 92,
    ]
    for f in report.findings:
        lines.append(
            f"{f.status:<7} {f.severity:<9} {f.control_id:<13} {f.title[:41]:<42} {f.detail}"
        )
    if show_fix and report.remediation_cli:
        lines.append("\n--- Suggested Cisco IOS Remediation CLI ---")
        lines.append("configure terminal")
        lines.extend(report.remediation_cli)
        lines.append("end\nwrite memory")
    return "\n".join(lines)


def format_markdown(report: AuditReport, before: Optional[AuditReport] = None) -> str:
    out = [
        f"# Cisco IOS Security Audit — `{report.hostname}` ({report.role})",
        "",
    ]
    target_md = report.target.replace("\\", "/")
    if before is not None:
        before_md = before.target.replace("\\", "/")
        out.extend(
            [
                "## Before vs. After Hardening Summary",
                "",
                "| Stage | Config | Score | Grade | Passed | Failed |",
                "| :--- | :--- | :---: | :---: | :---: | :---: |",
                f"| **Before (Base)** | `{before_md}` | **{before.score}/100** | **{before.grade}** | {before.passed} | {before.failed} |",
                f"| **After (Hardened)** | `{target_md}` | **{report.score}/100** | **{report.grade}** | {report.passed} | {report.failed} |",
                "",
            ]
        )
    else:
        out.extend(
            [
                f"- **Target:** `{target_md}`",
                f"- **Score:** **{report.score}/100** (**Grade {report.grade}**)",
                f"- **Controls:** {report.passed} passed · {report.failed} failed",
                "",
            ]
        )

    out.extend(
        [
            "## Control Verification Matrix",
            "",
            "| Status | Severity | Control ID | Check | Details |",
            "| :---: | :---: | :--- | :--- | :--- |",
        ]
    )
    for f in report.findings:
        badge = "PASS" if f.status == "PASS" else "**FAIL**"
        out.append(f"| {badge} | `{f.severity}` | `{f.control_id}` | {f.title} | {f.detail} |")

    if report.remediation_cli:
        out.extend(
            [
                "",
                "## Suggested Remediation CLI",
                "",
                "```cisco",
                "configure terminal",
                *report.remediation_cli,
                "end",
                "write memory",
                "```",
            ]
        )
    return "\n".join(out) + "\n"


def format_sarif(report: AuditReport) -> dict:
    """Export failed checks as SARIF 2.1.0 for GitHub Code Scanning."""
    level_map = {"CRITICAL": "error", "HIGH": "error", "MEDIUM": "warning", "LOW": "note"}
    rules = []
    results = []
    seen = set()
    for f in report.findings:
        if f.control_id not in seen:
            seen.add(f.control_id)
            rules.append(
                {
                    "id": f.control_id,
                    "shortDescription": {"text": f.title},
                    "help": {"text": f.remediation or f.detail},
                }
            )
        if f.status != "PASS":
            results.append(
                {
                    "ruleId": f.control_id,
                    "level": level_map.get(f.severity, "warning"),
                    "message": {"text": f"{f.title}: {f.detail}"},
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": report.target.replace("\\", "/")},
                                "region": {"startLine": 1},
                            }
                        }
                    ],
                }
            )
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "cisco_audit.py",
                        "informationUri": "https://github.com/Kazakio/network-security-labs",
                        "rules": rules,
                    }
                },
                "results": results,
            }
        ],
    }


def exceeds_threshold(report: AuditReport, fail_on: Optional[str]) -> bool:
    if not fail_on:
        return False
    min_rank = SEVERITY_RANK[fail_on.upper()]
    return any(
        f.status == "FAIL" and SEVERITY_RANK.get(f.severity, 0) >= min_rank
        for f in report.findings
    )


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    ap.add_argument("config", type=Path, help="Base Cisco IOS config file to audit")
    ap.add_argument(
        "--overlay",
        type=Path,
        action="append",
        default=[],
        help="Optional hardening config overlay(s) applied on top of base config",
    )
    ap.add_argument(
        "--role",
        choices=["auto", "router", "switch"],
        default="auto",
        help="Device role (default: auto-detect)",
    )
    ap.add_argument("--fix", action="store_true", help="Print copy-paste CLI remediation block")
    ap.add_argument("--md", type=Path, help="Write Markdown audit report to file")
    ap.add_argument("--json", dest="json_out", type=Path, help="Write JSON report to file")
    ap.add_argument("--sarif", type=Path, help="Write SARIF 2.1.0 report to file")
    ap.add_argument(
        "--fail-on",
        choices=["critical", "high", "medium", "low"],
        help="Exit with code 1 if any FAIL finding meets or exceeds this severity",
    )
    args = ap.parse_args(argv)

    all_paths = [args.config, *args.overlay]
    for p in all_paths:
        if not p.exists():
            print(f"ERROR: Config file not found: {p}", file=sys.stderr)
            return 2

    before_report: Optional[AuditReport] = None
    if args.overlay:
        base_cfg = parse_cisco_configs([args.config], role_override=args.role)
        before_report = audit_config(base_cfg, target_label=str(args.config))

    merged_cfg = parse_cisco_configs(all_paths, role_override=args.role)
    label = " + ".join(str(p) for p in all_paths)
    report = audit_config(merged_cfg, target_label=label)

    print(format_terminal(report, show_fix=args.fix))

    if args.md:
        args.md.parent.mkdir(parents=True, exist_ok=True)
        args.md.write_text(format_markdown(report, before=before_report), encoding="utf-8")
    if args.json_out:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(json.dumps(asdict(report), indent=2), encoding="utf-8")
    if args.sarif:
        args.sarif.parent.mkdir(parents=True, exist_ok=True)
        args.sarif.write_text(json.dumps(format_sarif(report), indent=2), encoding="utf-8")

    return 1 if exceeds_threshold(report, args.fail_on) else 0


if __name__ == "__main__":
    raise SystemExit(main())
