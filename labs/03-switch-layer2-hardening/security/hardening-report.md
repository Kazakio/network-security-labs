# Hardening Report — Lab 03: Layer 2 Switch Security

Apply [`hardening-SW-ACCESS.txt`](hardening-SW-ACCESS.txt) **after** [`../configs/SW-ACCESS.txt`](../configs/SW-ACCESS.txt). Every control below mitigates a specific Layer 2 or management-plane attack vector without breaking valid user traffic on VLAN 10 (`SALES`) or VLAN 20 (`IT`).

## Threat-to-Control Matrix

| # | Attack Vector | Cisco IOS Control | Why It Works | Verification Command |
| :-: | :--- | :--- | :--- | :--- |
| 1 | **MAC Flooding / CAM Table Exhaustion** | `switchport port-security` (`max 2`, `sticky`, `restrict`) | Caps learned MACs per access port and drops/logs frames from unauthorized MACs without silently opening the port | `show port-security` / `show port-security interface fa0/1` |
| 2 | **Rogue DHCP Server / Starvation** | `ip dhcp snooping` + `vlan 10,20` + `trust` on `Gi0/1` | Drops DHCP `OFFER`/`ACK` replies from untrusted user ports; only the uplink trunk can forward server offers | `show ip dhcp snooping` / `show ip dhcp snooping binding` |
| 3 | **ARP Poisoning / Layer 2 MitM** | `ip arp inspection vlan 10,20` + `trust` on `Gi0/1` | Validates ARP packets on untrusted ports against the trusted DHCP snooping binding table | `show ip arp inspection` / `show ip arp inspection statistics` |
| 4 | **Rogue Switch / STP Root Hijack** | `spanning-tree portfast bpduguard default` | Immediately `err-disable`s any edge access port that receives an unexpected STP BPDU | `show spanning-tree summary` |
| 5 | **VLAN Hopping (Switch Spoofing / Double Tagging)** | `switchport nonegotiate` + `native vlan 99` + `allowed vlan 10,20,99` | Disables DTP dynamic trunk negotiation, moves native VLAN off default VLAN 1, and prunes unused VLANs from the trunk | `show interfaces trunk` / `show interfaces gi0/1 switchport` |
| 6 | **Physical Port Plug-In Attack** | Unused `Fa0/3-24` parked in `VLAN 999` + `shutdown` | Prevents walk-up devices from gaining connectivity on spare switchports | `show vlan brief` / `show interfaces status` |
| 7 | **Cleartext Management / Brute Force** | SSHv2 (RSA 2048), `transport input ssh`, `MGMT-ONLY` VTY ACL (`deny any log`), `login block-for` | Eliminates Telnet, restricts SSH to management/IT subnets, throttles brute force, and logs denied attempts | `show ip ssh` / `show access-lists MGMT-ONLY` / `show login` |

## Automated Pre-Deploy Verification

Run the included Python auditors before deploying to hardware or Packet Tracer:

```bash
python tools/cisco_audit.py labs/03-switch-layer2-hardening/configs/SW-ACCESS.txt \
  --overlay labs/03-switch-layer2-hardening/security/hardening-SW-ACCESS.txt \
  --role switch --fail-on high

python tools/acl_lint.py labs/03-switch-layer2-hardening/configs/SW-ACCESS.txt \
  --overlay labs/03-switch-layer2-hardening/security/hardening-SW-ACCESS.txt \
  --fail-on high
```

See the full live-generated Before/After report in [`audit-before-after.md`](audit-before-after.md) (**0/100 Grade F → 100/100 Grade A across 19/19 controls**).
