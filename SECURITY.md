# Security Policy & Authorized Use

## Authorized Scope Only
All scripts in [`tools/`](tools/) are designed for **defensive auditing, education, and authorized lab verification**:
- `tools/cisco_audit.py` and `tools/acl_lint.py` operate strictly offline on configuration files.
- `tools/pcap_triage.py` analyzes local packet capture files you already own.
- `tools/net_preflight.py` enforces a **fail-closed scope guard** that restricts active probes to loopback and RFC1918 private lab networks unless `--allow-public` is explicitly passed for a target you have written authorization to test.

## Lab Credentials Notice
Passwords inside `labs/*/configs/` and `labs/*/security/` are **synthetic Packet Tracer lab placeholders** documented for educational verification only. Never reuse example lab passwords on production devices.

## Reporting a Vulnerability
If you spot a bug, false negative, or security issue in any script in this repository, please open a GitHub issue with reproduction steps (and redact any sensitive data).
