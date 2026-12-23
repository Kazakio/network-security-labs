# Pre-Action Security Check Toolkit

Every tool in [`tools/`](../tools/) is built with **Python 3 standard library only** (zero third-party installs required) so you can run security checks *before* deploying a Cisco config, opening a PCAP, scanning a lab host, or pushing changes to GitHub.

---

## 1. Before Applying a Cisco Config — `tools/cisco_audit.py`

Audits Cisco IOS / IOS-XE router and switch configs (including Packet Tracer CLI paste scripts) against CIS Cisco Benchmark & CCNA security controls.

```bash
# Audit a base router config
python tools/cisco_audit.py labs/01-two-site-ospf/configs/R1.txt

# Audit base + hardening overlay together, generate Markdown + SARIF, fail CI on HIGH+
python tools/cisco_audit.py labs/01-two-site-ospf/configs/R1.txt \
  --overlay labs/01-two-site-ospf/security/hardening-R1.txt \
  --md labs/01-two-site-ospf/security/audit-before-after.md \
  --fail-on high

# Audit a Layer 2 switch and print copy-paste CLI fixes
python tools/cisco_audit.py labs/02-vlan-router-on-a-stick/configs/SW.txt --role switch --fix
```

### Controls Covered
- **Authentication:** Strong `enable secret` (no plain `enable password`), `service password-encryption`, `security passwords min-length >= 8`, named `username ... secret`, `login block-for` brute-force throttling.
- **Management Plane:** SSHv2 (`ip domain-name`, RSA >= 2048, `ip ssh version 2`), VTY `transport input ssh` (Telnet blocked), `login local` / AAA, inbound VTY `access-class` ACL, console & VTY `exec-timeout`, clean legal banner.
- **Services & Logging:** `no ip http server`, `service timestamps log datetime`, `logging buffered` / `logging host`.
- **Routing Plane (OSPF):** Message-digest neighbor authentication, `passive-interface` on LAN links.
- **Switch Layer 2 Security:** Port Security, `switchport nonegotiate` (DTP off), STP BPDU Guard, DHCP Snooping + trusted uplink, Dynamic ARP Inspection (DAI), trunk VLAN pruning + non-default native VLAN.

---

## 2. Before Applying a Cisco ACL — `tools/acl_lint.py`

Catches common Standard & Extended ACL mistakes before deployment:
- `ACL-BROAD-001` / `ACL-VTY-001` (`CRITICAL`): `permit any` / `permit ip any any` (especially on VTY lines)
- `ACL-SHADOW-001` (`HIGH`): Unreachable rules after a catch-all or duplicate entries
- `ACL-WILDCARD-001` (`HIGH`): Subnet mask accidentally typed instead of inverted wildcard mask (e.g., `255.255.255.0`)
- `ACL-MISSING-DEF-001` (`HIGH`): Interface or VTY references an undefined ACL
- `ACL-DENY-LOG-001` (`MEDIUM`/`LOW`): Missing explicit `deny any log` visibility

```bash
python tools/acl_lint.py labs/01-two-site-ospf/configs/R1.txt \
  --overlay labs/01-two-site-ospf/security/hardening-R1.txt \
  --fail-on high
```

---

## 3. Before Deep-Diving a Capture in Wireshark — `tools/pcap_triage.py`

Wraps `tshark` for a fast defensive pre-triage on `.pcap` / `.pcapng` files:
- Cleartext traffic detection (Telnet, FTP, HTTP, SNMP, LDAP)
- Deprecated TLS handshakes (SSLv3, TLS 1.0, TLS 1.1)
- ARP spoofing indicator (multiple MAC addresses claiming the same IPv4)
- High-entropy / long DNS subdomain heuristic (DNS tunneling screening)
- Top talkers & destination ports summary

```bash
python tools/pcap_triage.py capture.pcapng --md triage.md --fail-on high
```

---

## 4. Before Running Active Lab Checks — `tools/net_preflight.py`

Runs environment and authorized target verification with a **fail-closed scope guard**:
- Blocks public IPs unless `--allow-public` is explicitly passed
- Checks local tool readiness (`python`, `git`, `ssh`, `nmap`, `tshark`)
- Verifies expected-open and expected-closed TCP ports (e.g., SSH open, Telnet refused)
- Verifies SSH-2.0 banner (flags SSH-1.x) and TLS >= 1.2 + certificate expiration

```bash
# Check local tooling readiness
python tools/net_preflight.py --check-tools

# Verify hardened lab router management plane
python tools/net_preflight.py --target 192.168.10.1 --expect-open 22 --expect-closed 23,80 --check-ssh
```

---

## 5. First-60-Seconds Network Troubleshooting — `tools/net_diag.py`

Walks through OSI layers cleanly on Windows, Linux, or macOS to isolate where a connectivity issue lives (LAN/gateway vs. routing/NAT vs. DNS vs. TCP firewall/service port) and prints ticket-ready Markdown or JSON output:

```bash
# Default check (gateway -> 1.1.1.1 -> DNS github.com -> TCP/443)
python tools/net_diag.py

# Diagnose a specific host/service and export a ticket report
python tools/net_diag.py --host github.com --ports 443,22 --md ticket-diag.md
```

---

## 6. Before Deploying a VLAN / Subnet Plan — `tools/cidr_check.py`

Validates a CSV addressing plan (including `tools/vlsm.py --csv` output) or inline `NAME=CIDR@GATEWAY` specs before applying interfaces or DHCP pools:
- Flags duplicate or overlapping subnets (`CIDR-OVERLAP-001`)
- Catches host bits accidentally set on a network address (`CIDR-SYNTAX-001`)
- Validates gateway IPs against subnet boundaries and network/broadcast addresses (`CIDR-GW-001`)
- Verifies mask, broadcast, host capacity, supernet containment, and lists remaining free CIDR blocks

```bash
# Validate Lab 01 addressing plan and show unused space in 192.168.10.0/24
python tools/cidr_check.py --csv labs/01-two-site-ospf/addressing-plan.csv --base 192.168.10.0/24

# Validate inline VLAN entries quickly
python tools/cidr_check.py Sales=192.168.10.0/26@192.168.10.1 IT=192.168.10.64/27@192.168.10.65
```

---

## 7. Multi-Resolver DNS Consistency & Hijack Check — `tools/dns_probe.py`

Queries your system resolver alongside public or internal DNS servers using raw RFC 1035 UDP packets (no `dig` or `dnspython` required):
- Flags local DNS hijacking / `hosts` overrides (`DNS-HIJACK-001`)
- Detects `NXDOMAIN` splits across resolvers (`DNS-NXDOMAIN-SPLIT`)
- Reports UDP/53 timeouts, disjoint records, TTLs, and resolver RTT latency

```bash
python tools/dns_probe.py github.com
python tools/dns_probe.py example.com --type TXT --resolvers 1.1.1.1,8.8.8.8,9.9.9.9 --md dns-report.md
```

---

## Running the Automated Test Suite

```bash
python -m unittest discover -s tests -v
```
