# Cisco IOS Security Audit — `R1` (router)

## Before vs. After Hardening Summary

| Stage | Config | Score | Grade | Passed | Failed |
| :--- | :--- | :---: | :---: | :---: | :---: |
| **Before (Base)** | `labs/01-two-site-ospf/configs/R1.txt` | **0/100** | **F** | 4 | 11 |
| **After (Hardened)** | `labs/01-two-site-ospf/configs/R1.txt + labs/01-two-site-ospf/security/hardening-R1.txt` | **100/100** | **A** | 15 | 0 |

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
| PASS | `HIGH` | `IOS-RTG-001` | OSPF neighbor authentication enabled | OSPF message-digest authentication is configured. |
| PASS | `MEDIUM` | `IOS-RTG-002` | OSPF passive-interface configured on LANs | OSPF passive-interface suppresses unnecessary hellos on LAN segments. |
