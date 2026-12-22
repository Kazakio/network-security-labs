# Cisco IOS Security Audit — `SW-ACCESS` (switch)

## Before vs. After Hardening Summary

| Stage | Config | Score | Grade | Passed | Failed |
| :--- | :--- | :---: | :---: | :---: | :---: |
| **Before (Base)** | `labs/03-switch-layer2-hardening/configs/SW-ACCESS.txt` | **0/100** | **F** | 2 | 17 |
| **After (Hardened)** | `labs/03-switch-layer2-hardening/configs/SW-ACCESS.txt + labs/03-switch-layer2-hardening/security/hardening-SW-ACCESS.txt` | **100/100** | **A** | 19 | 0 |

## Control Verification Matrix

| Status | Severity | Control ID | Check | Details |
| :---: | :---: | :--- | :--- | :--- |
| PASS | `CRITICAL` | `IOS-AUTH-001` | Strong enable secret (no plain enable password) | Strong/hashed 'enable secret' configured. |
| PASS | `HIGH` | `IOS-AUTH-002` | Password encryption service enabled | 'service password-encryption' is enabled. |
| PASS | `MEDIUM` | `IOS-AUTH-003` | Minimum password length policy (>= 8) | Minimum password length set to 10. |
| PASS | `HIGH` | `IOS-AUTH-004` | Per-user local account with hashed secret | Named local user configured with 'secret'. |
| PASS | `HIGH` | `IOS-AUTH-005` | Login brute-force throttling (login block-for) | Brute-force throttling configured via 'login block-for'. |
| PASS | `CRITICAL` | `IOS-MGMT-001` | SSH version 2 enabled with domain & strong RSA key | SSHv2 and IP domain name are configured (RSA >= 2048). |
| PASS | `CRITICAL` | `IOS-MGMT-002` | VTY lines enforce SSH only (Telnet disabled) | All configured VTY blocks restrict transport to SSH/none. |
| PASS | `HIGH` | `IOS-MGMT-003` | VTY uses local/AAA authentication (no shared line password) | VTY lines authenticate via 'login local' or AAA. |
| PASS | `HIGH` | `IOS-MGMT-004` | VTY restricted by management ACL (access-class) | Inbound 'access-class' ACL applied on all VTY lines. |
| PASS | `MEDIUM` | `IOS-MGMT-005` | Idle session timeout (exec-timeout <= 15m) on console & VTY | Valid 'exec-timeout' configured on both console and VTY lines. |
| PASS | `LOW` | `IOS-MGMT-006` | Legal warning banner (no version leakage) | Legal warning banner present without vendor/version leakage. |
| PASS | `HIGH` | `IOS-SVC-001` | Disable insecure HTTP management server | Plaintext HTTP server is not enabled. |
| PASS | `MEDIUM` | `IOS-LOG-001` | Security logging & datetime timestamps enabled | Log timestamps and buffered/remote logging are configured. |
| PASS | `HIGH` | `IOS-L2-001` | Port Security enabled on active access ports | Port security configured across all 2 active access port(s). |
| PASS | `MEDIUM` | `IOS-L2-002` | Dynamic Trunking Protocol disabled (switchport nonegotiate) | DTP negotiation disabled on active switchports. |
| PASS | `HIGH` | `IOS-L2-003` | STP BPDU Guard enabled for edge ports | BPDU Guard protects access ports from rogue switches. |
| PASS | `HIGH` | `IOS-L2-004` | DHCP Snooping enabled with trusted uplink | DHCP snooping is active on VLANs with trusted uplink port(s). |
| PASS | `MEDIUM` | `IOS-L2-005` | Dynamic ARP Inspection (DAI) enabled | DAI protects VLANs against ARP spoofing / MitM. |
| PASS | `MEDIUM` | `IOS-L2-006` | Trunk ports prune VLANs and move native VLAN off VLAN 1 | Trunk ports restrict allowed VLANs and use a non-default native VLAN. |
