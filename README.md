<p align="center">
  <img src="assets/banner.svg" alt="network-security-labs" width="100%" />
</p>

<p align="center">
  <a href="https://github.com/Kazakio/network-security-labs/actions/workflows/security-gate.yml"><img src="https://github.com/Kazakio/network-security-labs/actions/workflows/security-gate.yml/badge.svg" alt="Security Gate CI" /></a>
  <img src="https://img.shields.io/badge/Cisco-Packet%20Tracer%209.0-1BA0D7?style=flat-square&logo=cisco&logoColor=white" alt="Cisco Packet Tracer 9.0" />
  <img src="https://img.shields.io/badge/CCNA-200--301-0B1F3A?style=flat-square&logo=cisco&logoColor=white" alt="CCNA 200-301" />
  <img src="https://img.shields.io/badge/labs-3-1BA0D7?style=flat-square" alt="3 labs" />
  <img src="https://img.shields.io/badge/security%20tools-8-0E7C86?style=flat-square" alt="8 tools" />
  <img src="https://img.shields.io/badge/license-MIT-lightgrey?style=flat-square" alt="MIT license" />
</p>

Cisco routing, switching, and network security labs built in Packet Tracer — paired with **zero-dependency Python pre-action security auditors** enforced automatically via GitHub Actions CI. Each lab includes the topology, addressing plan, device configs, hardening verification, and captured output.

## Labs

<table>
  <tr>
    <td width="50%" valign="top">
      <a href="labs/01-two-site-ospf"><img src="assets/lab01-card.png" alt="Lab 01 topology" width="100%" /></a>
      <br/>
      <b><a href="labs/01-two-site-ospf">01 - Two-site OSPF + hardening</a></b>
      <br/>
      <sub>Two sites over a point-to-point link, routed with OSPF, then hardened and audited (<b>0/100 F &rarr; 100/100 A</b>).</sub>
      <br/>
      <sub><code>VLSM</code> <code>OSPF area 0</code> <code>SSHv2</code> <code>VTY ACL</code> <code>login block-for</code> <code>OSPF MD5</code></sub>
    </td>
    <td width="50%" valign="top">
      <a href="labs/02-vlan-router-on-a-stick"><img src="assets/lab02-card.png" alt="Lab 02 topology" width="100%" /></a>
      <br/>
      <b><a href="labs/02-vlan-router-on-a-stick">02 - VLANs + router-on-a-stick + DHCP</a></b>
      <br/>
      <sub>Two VLANs on one switch, inter-VLAN routing and DHCP on the router.</sub>
      <br/>
      <sub><code>VLANs</code> <code>802.1Q</code> <code>subinterfaces</code> <code>DHCP pools</code></sub>
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <a href="labs/03-switch-layer2-hardening"><img src="assets/lab03-card.svg" alt="Lab 03 Switch Layer 2 Hardening" width="100%" /></a>
      <br/>
      <b><a href="labs/03-switch-layer2-hardening">03 - Layer 2 switch security &amp; hardening</a></b>
      <br/>
      <sub>Full Catalyst access switch defense against MAC flooding, rogue DHCP, ARP spoofing, and VLAN hopping (<b>0/100 F &rarr; 100/100 A</b>).</sub>
      <br/>
      <sub><code>Port Security</code> <code>DHCP Snooping</code> <code>DAI</code> <code>BPDU Guard</code> <code>Native VLAN 99</code> <code>SSHv2</code></sub>
    </td>
    <td width="50%" valign="top">
      <a href="docs/security-checks.md"><img src="assets/security-tools-card.svg" alt="Pre-Action Security Check Toolkit" width="100%" /></a>
      <br/>
      <b><a href="docs/security-checks.md">Pre-Action Security Check Toolkit</a></b>
      <br/>
      <sub>Zero-dep Python auditors for Cisco IOS configs, ACLs, PCAPs, and authorized SSH/TLS pre-flight verification.</sub>
      <br/>
      <sub><code>cisco_audit.py</code> <code>acl_lint.py</code> <code>pcap_triage.py</code> <code>net_preflight.py</code> <code>SARIF</code></sub>
    </td>
  </tr>
</table>

## Pre-Action Security Check Toolkit

Before applying a router/switch config, loading an ACL, digging into a PCAP, or probing a lab host, run the corresponding Python check in [`tools/`](tools/) (see full guide in [`docs/security-checks.md`](docs/security-checks.md)):

| Script | Runs Before You... | What It Checks | Outputs |
| :--- | :--- | :--- | :--- |
| **[`tools/cisco_audit.py`](tools/cisco_audit.py)** | Apply a Cisco IOS router/switch config | 20+ CIS & CCNA controls (SSHv2, Telnet ban, `enable secret`, VTY ACL, `login block-for`, OSPF MD5, Port Security, BPDU Guard, DHCP Snooping, DAI) | CLI table, Markdown, JSON, SARIF 2.1.0, `--fix` CLI |
| **[`tools/acl_lint.py`](tools/acl_lint.py)** | Apply a Standard/Extended Cisco ACL | `permit any` / broad VTY rules, shadowed/duplicate ACEs, subnet-mask-as-wildcard typos, missing `deny any log`, undefined/unused ACLs | CLI, Markdown, JSON |
| **[`tools/pcap_triage.py`](tools/pcap_triage.py)** | Open a `.pcap`/`.pcapng` in Wireshark | `tshark` pre-triage for cleartext protocols (Telnet/FTP/HTTP/SNMP), weak TLS (< 1.2), ARP spoofing indicators, high-entropy DNS tunneling | CLI, Markdown, JSON |
| **[`tools/net_preflight.py`](tools/net_preflight.py)** | Run an active lab test or scan | Fail-closed RFC1918/loopback scope guard, local tool readiness (`nmap`/`tshark`/`ssh`), SSHv2 banner probe, TLS >= 1.2 & cert expiry, port policy | CLI, Markdown, JSON |
| **[`tools/net_diag.py`](tools/net_diag.py)** | Troubleshoot a network outage or ticket | First-60-seconds OSI layer-by-layer diagnostics (local IP, gateway ping, routed ICMP loss/RTT, DNS timing, TCP port reachability + root-cause verdict) | CLI, Markdown, JSON |
| **[`tools/cidr_check.py`](tools/cidr_check.py)** | Apply a VLAN or subnet addressing plan | Detects overlapping CIDRs, invalid host bits, bad gateways (network/broadcast/out-of-range), capacity shortfalls, and computes free CIDR blocks | CLI, Markdown, JSON |
| **[`tools/dns_probe.py`](tools/dns_probe.py)** | Verify DNS or suspect hijacking/caching | Zero-dep RFC 1035 UDP multi-resolver probe comparing local OS DNS vs. `1.1.1.1`/`8.8.8.8`/`9.9.9.9` (flags local hijacks, NXDOMAIN splits, timeouts, latency) | CLI, Markdown, JSON |
| **[`tools/vlsm.py`](tools/vlsm.py)** | Plan subnet addressing | Largest-first VLSM allocation with subnet, mask, wildcard, gateway, host range, and broadcast | CLI, Markdown, CSV |

### Verified Before / After Audit Example (Lab 01 — R1)

```bash
# Base config vs. hardened overlay (full report in labs/01-two-site-ospf/security/audit-before-after.md)
python tools/cisco_audit.py labs/01-two-site-ospf/configs/R1.txt \
  --overlay labs/01-two-site-ospf/security/hardening-R1.txt \
  --fail-on high
```

| Stage | Config | Score | Grade | Controls Passed |
| :--- | :--- | :---: | :---: | :---: |
| **Before (Base)** | `labs/01-two-site-ospf/configs/R1.txt` | **0/100** | **F** | 4 / 15 |
| **After (Hardened)** | `R1.txt + security/hardening-R1.txt` | **100/100** | **A** | **15 / 15** |

See the full generated report in [`labs/01-two-site-ospf/security/audit-before-after.md`](labs/01-two-site-ospf/security/audit-before-after.md).

## Repository layout

```text
.github/workflows/
  security-gate.yml    CI: unit tests, hardened config audits, ACL lint, Bandit, Gitleaks
docs/
  security-checks.md   Pre-action security toolkit documentation
labs/
  <lab>/
    README.md          overview, addressing, design notes
    configs/           device configurations (paste into the CLI)
    security/          hardening configs & automated audit reports
    outputs/           show / ping output captured from the running lab
    images/            topology screenshot
    *.pkt              Packet Tracer file (where included)
tools/
  cisco_audit.py       offline Cisco IOS / L2 switch hardening auditor
  acl_lint.py          Cisco Standard/Extended ACL linter
  pcap_triage.py       tshark-backed defensive PCAP pre-triage
  net_preflight.py     authorized scope-guarded SSH/TLS/port pre-flight check
  net_diag.py          first-60-seconds OSI layer-by-layer network troubleshooter
  cidr_check.py        subnet/VLAN overlap, gateway & capacity validator
  dns_probe.py         zero-dep RFC 1035 multi-resolver DNS consistency & hijack probe
  vlsm.py              VLSM subnet calculator
tests/
  test_tools.py        zero-dependency unittest suite
```

## Verification & CI

```bash
python -m unittest discover -s tests -v
```

Every push and pull request runs [`.github/workflows/security-gate.yml`](.github/workflows/security-gate.yml): unit tests, live Cisco hardening & ACL checks on Lab 01 (`R1` and `R2`), Python Bandit SAST, and Gitleaks secret scanning.

## Environment

- Cisco Packet Tracer 9.0 (Routers: ISR4331, Switches: Catalyst 2960-24TT)
- Python 3.10+ (standard library only; `tshark` optional for `pcap_triage.py`)

Passwords in the lab configs are educational placeholders — see [`SECURITY.md`](SECURITY.md).

## Roadmap

- [x] Offline Cisco IOS hardening auditor, ACL linter, PCAP triage & pre-flight scripts + CI gate
- [x] Switch security lab: port security, DHCP snooping, DAI, BPDU guard (`labs/03-switch-layer2-hardening`)
- [ ] Standard and extended ACLs lab
- [ ] NAT/PAT to an ISP
- [ ] Multi-area OSPF
- [ ] Site-to-site VPN (GRE over IPsec)
