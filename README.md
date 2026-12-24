# network-security-labs

[![Security Gate CI](https://github.com/Kazakio/network-security-labs/actions/workflows/security-gate.yml/badge.svg)](https://github.com/Kazakio/network-security-labs/actions/workflows/security-gate.yml)

My Cisco Packet Tracer routing/switching labs alongside the Python scripts I use to audit router/switch configs, lint ACLs, validate subnets, and run quick network checks before applying changes.

Every lab includes the topology, addressing table, raw device configs, hardening configs, and verification output. GitHub Actions runs the unit tests and audits the hardened lab configs on every push.

## Labs

<table>
  <tr>
    <td width="50%" valign="top">
      <a href="labs/01-two-site-ospf"><img src="assets/lab01-card.png" alt="Lab 01 topology" width="100%" /></a>
      <br/>
      <b><a href="labs/01-two-site-ospf">01 - Two-site OSPF + hardening</a></b>
      <br/>
      <sub>Two sites over a serial/point-to-point link with OSPF area 0, then locked down with SSHv2, VTY ACLs, login blocking, and OSPF MD5 (0/100 F -> 100/100 A).</sub>
    </td>
    <td width="50%" valign="top">
      <a href="labs/02-vlan-router-on-a-stick"><img src="assets/lab02-card.png" alt="Lab 02 topology" width="100%" /></a>
      <br/>
      <b><a href="labs/02-vlan-router-on-a-stick">02 - VLANs + router-on-a-stick + DHCP</a></b>
      <br/>
      <sub>Two VLANs on one switch, 802.1Q trunking, router subinterfaces, and DHCP pools.</sub>
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <a href="labs/03-switch-layer2-hardening"><img src="assets/lab03-card.svg" alt="Lab 03 Switch Layer 2 Hardening" width="100%" /></a>
      <br/>
      <b><a href="labs/03-switch-layer2-hardening">03 - Layer 2 switch hardening</a></b>
      <br/>
      <sub>Catalyst access switch hardened against MAC flooding, rogue DHCP, ARP spoofing, and VLAN hopping with Port Security, DHCP Snooping, DAI, and BPDU Guard (0/100 F -> 100/100 A).</sub>
    </td>
    <td width="50%" valign="top">
      <a href="docs/security-checks.md"><img src="assets/security-tools-card.svg" alt="Pre-Action Security Scripts" width="100%" /></a>
      <br/>
      <b><a href="docs/security-checks.md">Pre-change scripts (`tools/`)</a></b>
      <br/>
      <sub>Python scripts for auditing IOS configs, catching ACL mistakes, subnet/CIDR checks, raw UDP DNS probing, and quick PCAP triage.</sub>
    </td>
  </tr>
</table>

## Scripts in `tools/`

All scripts use the Python standard library only (`tshark` is optional for `pcap_triage.py`). Full usage notes are in [`docs/security-checks.md`](docs/security-checks.md).

- [`tools/cisco_audit.py`](tools/cisco_audit.py) - Offline Cisco IOS router and L2 switch hardening checker (SSHv2, Telnet, `enable secret`, VTY ACL, OSPF MD5, Port Security, DHCP Snooping, DAI, BPDU Guard). Outputs CLI, Markdown, JSON, SARIF, or `--fix` remediation snippets.
- [`tools/acl_lint.py`](tools/acl_lint.py) - Catches `permit any`, shadowed/duplicate lines, subnet-mask-as-wildcard typos, missing `deny any log`, and unused ACLs before pasting into a router.
- [`tools/cidr_check.py`](tools/cidr_check.py) - Checks a VLAN/subnet plan for overlapping CIDRs, bad host bits, invalid gateways, and capacity shortfalls, and lists free blocks.
- [`tools/vlsm.py`](tools/vlsm.py) - Largest-first VLSM subnet planner (CLI, Markdown, CSV).
- [`tools/net_diag.py`](tools/net_diag.py) - First-60-seconds layer-by-layer network check (local IP, default gateway, ICMP latency/loss, DNS timing, TCP port check).
- [`tools/dns_probe.py`](tools/dns_probe.py) - Raw RFC 1035 UDP DNS query tool comparing the local OS resolver against `1.1.1.1`, `8.8.8.8`, and `9.9.9.9` to spot split-DNS or local hijacks.
- [`tools/pcap_triage.py`](tools/pcap_triage.py) - Runs `tshark` over a `.pcap`/`.pcapng` to flag cleartext protocols, old TLS, ARP anomalies, and high-entropy DNS labels before opening Wireshark.
- [`tools/net_preflight.py`](tools/net_preflight.py) - Scope-guarded SSH/TLS/port check for lab hosts (blocks public IPs unless `--allow-public` is set).

### Example: Lab 01 before/after audit

```bash
python tools/cisco_audit.py labs/01-two-site-ospf/configs/R1.txt \
  --overlay labs/01-two-site-ospf/security/hardening-R1.txt \
  --fail-on high
```

Base `R1.txt` scores **0/100 (F, 4/15 passed)**. With `security/hardening-R1.txt` applied, it scores **100/100 (A, 15/15 passed)**. Full diff is in [`labs/01-two-site-ospf/security/audit-before-after.md`](labs/01-two-site-ospf/security/audit-before-after.md).

## Running tests

```bash
python -m unittest discover -s tests -v
```

CI runs the unit tests, Lab 01 & Lab 03 hardening/ACL gates, Bandit, and Gitleaks in [`.github/workflows/security-gate.yml`](.github/workflows/security-gate.yml).

## Lab environment & next up

- Cisco Packet Tracer 9.0 (ISR4331 routers, Catalyst 2960-24TT switches)
- Python 3.10+ (stdlib only)
- Lab passwords are fake placeholders; see [`SECURITY.md`](SECURITY.md).

Still planning to add:
- [ ] Extended ACL lab
- [ ] NAT/PAT to an ISP
- [ ] Multi-area OSPF
- [ ] GRE over IPsec VPN
