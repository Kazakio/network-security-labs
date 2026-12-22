"""Unit tests for all network engineering & pre-action security scripts."""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

import acl_lint
import cisco_audit
import net_preflight
import pcap_triage
import vlsm


class TestVlsm(unittest.TestCase):
    def test_vlsm_allocates_largest_first(self) -> None:
        net, rows, _ = vlsm.plan("192.168.10.0/24", [("IT", 25), ("Sales", 50), ("Link", 2)])
        self.assertEqual(str(net), "192.168.10.0/24")
        self.assertEqual([r["name"] for r in rows], ["Sales", "IT", "Link"])
        self.assertEqual(rows[0]["subnet"], "192.168.10.0/26")
        self.assertEqual(rows[2]["subnet"], "192.168.10.96/30")


class TestCiscoAudit(unittest.TestCase):
    def test_lab01_r1_improves_after_hardening_overlay(self) -> None:
        base_path = ROOT / "labs" / "01-two-site-ospf" / "configs" / "R1.txt"
        hard_path = ROOT / "labs" / "01-two-site-ospf" / "security" / "hardening-R1.txt"

        base_cfg = cisco_audit.parse_cisco_configs([base_path])
        base_rep = cisco_audit.audit_config(base_cfg, str(base_path))
        self.assertEqual(base_rep.hostname, "R1")
        self.assertEqual(base_rep.role, "router")
        self.assertLess(base_rep.score, 60)
        self.assertTrue(cisco_audit.exceeds_threshold(base_rep, "critical"))

        hard_cfg = cisco_audit.parse_cisco_configs([base_path, hard_path])
        hard_rep = cisco_audit.audit_config(hard_cfg, f"{base_path} + {hard_path}")
        self.assertGreaterEqual(hard_rep.score, 95)
        self.assertEqual(hard_rep.grade, "A")
        self.assertFalse(cisco_audit.exceeds_threshold(hard_rep, "high"))

    def test_lab02_switch_role_and_l2_findings(self) -> None:
        sw_path = ROOT / "labs" / "02-vlan-router-on-a-stick" / "configs" / "SW.txt"
        sw_cfg = cisco_audit.parse_cisco_configs([sw_path])
        sw_rep = cisco_audit.audit_config(sw_cfg, str(sw_path))
        self.assertEqual(sw_rep.role, "switch")
        failed_ids = {f.control_id for f in sw_rep.findings if f.status == "FAIL"}
        self.assertIn("IOS-L2-001", failed_ids)  # Port security
        self.assertIn("IOS-L2-003", failed_ids)  # BPDU guard
        self.assertIn("IOS-L2-004", failed_ids)  # DHCP snooping

    def test_lab03_switch_hardening_reaches_grade_a(self) -> None:
        base_path = ROOT / "labs" / "03-switch-layer2-hardening" / "configs" / "SW-ACCESS.txt"
        hard_path = ROOT / "labs" / "03-switch-layer2-hardening" / "security" / "hardening-SW-ACCESS.txt"

        before = cisco_audit.audit_config(cisco_audit.parse_cisco_configs([base_path]), str(base_path))
        self.assertEqual(before.role, "switch")
        self.assertEqual(before.grade, "F")

        after = cisco_audit.audit_config(
            cisco_audit.parse_cisco_configs([base_path, hard_path]), f"{base_path} + {hard_path}"
        )
        self.assertEqual(after.score, 100)
        self.assertEqual(after.grade, "A")
        self.assertEqual(after.failed, 0)

    def test_sarif_export_is_valid(self) -> None:
        base_path = ROOT / "labs" / "01-two-site-ospf" / "configs" / "R1.txt"
        cfg = cisco_audit.parse_cisco_configs([base_path])
        rep = cisco_audit.audit_config(cfg, str(base_path))
        sarif = cisco_audit.format_sarif(rep)
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertGreater(len(sarif["runs"][0]["results"]), 0)
        json.dumps(sarif)


class TestAclLint(unittest.TestCase):
    def test_catches_broad_vty_shadow_and_inverted_mask(self) -> None:
        sample = """
ip access-list standard BAD-VTY
 permit 192.168.10.0 255.255.255.0
 permit any
 deny 10.0.0.0 0.0.0.255
 exit
line vty 0 4
 access-class BAD-VTY in
 exit
"""
        res = acl_lint.lint_acls(sample, "sample")
        ids = {f.rule_id for f in res.findings}
        self.assertIn("ACL-WILDCARD-001", ids)
        self.assertIn("ACL-VTY-001", ids)
        self.assertIn("ACL-SHADOW-001", ids)

    def test_clean_hardened_mgmt_acl_has_no_high_findings(self) -> None:
        sample = """
ip access-list standard MGMT-ONLY
 permit 192.168.10.0 0.0.0.63
 deny any log
 exit
line vty 0 4
 access-class MGMT-ONLY in
 exit
"""
        res = acl_lint.lint_acls(sample, "clean")
        self.assertEqual(res.findings, [])


class TestPcapTriage(unittest.TestCase):
    def test_detects_cleartext_weak_tls_arp_spoof_and_dns_tunnel(self) -> None:
        records = [
            {"ip.src": "192.168.10.5", "tcp.dstport": "23", "_ws.col.Protocol": "TELNET"},
            {"ip.src": "192.168.10.5", "tcp.dstport": "443", "tls.handshake.version": "0x0301"},
            {"arp.src.proto_ipv4": "192.168.10.1", "arp.src.hw_mac": "aa:bb:cc:dd:ee:01"},
            {"arp.src.proto_ipv4": "192.168.10.1", "arp.src.hw_mac": "aa:bb:cc:dd:ee:99"},
            {
                "ip.src": "192.168.10.9",
                "udp.dstport": "53",
                "dns.qry.name": "a8f3k9m2q7x1p4z6w0b5n8c2v9r4t7y1.exfil.example.com",
            },
        ]
        rep = pcap_triage.analyze_records(records, "synthetic.pcapng")
        rule_ids = {f.rule_id for f in rep.findings}
        self.assertEqual(rule_ids, {"PCAP-CLEAR-001", "PCAP-TLS-001", "PCAP-ARP-001", "PCAP-DNS-001"})


class TestNetPreflight(unittest.TestCase):
    def test_scope_guard_blocks_public_by_default(self) -> None:
        ok, ip_str, msg = net_preflight.validate_target_scope("8.8.8.8", allow_public=False)
        self.assertFalse(ok)
        self.assertEqual(ip_str, "8.8.8.8")
        self.assertIn("BLOCKED", msg)

        ok_pub, _, _ = net_preflight.validate_target_scope("8.8.8.8", allow_public=True)
        self.assertTrue(ok_pub)

        ok_lab, _, _ = net_preflight.validate_target_scope("192.168.10.1", allow_public=False)
        self.assertTrue(ok_lab)

    def test_cli_check_tools_succeeds(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_json = Path(tmp) / "preflight.json"
            rc = net_preflight.main(["--check-tools", "--json", str(out_json)])
            self.assertEqual(rc, 0)
            data = json.loads(out_json.read_text(encoding="utf-8"))
            self.assertIn("python", data["tools"])


if __name__ == "__main__":
    unittest.main()
