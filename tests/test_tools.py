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
import cidr_check
import cisco_audit
import net_diag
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


class TestNetDiag(unittest.TestCase):
    def test_parses_windows_and_linux_ping_and_gateway(self) -> None:
        win_route = "          0.0.0.0          0.0.0.0     192.168.1.1    192.168.1.42     25\n"
        self.assertEqual(net_diag.parse_default_gateway(win_route, is_windows=True), "192.168.1.1")

        linux_route = "default via 10.10.10.1 dev eth0 proto dhcp\n"
        self.assertEqual(net_diag.parse_default_gateway(linux_route, is_windows=False), "10.10.10.1")

        win_ping = "Packets: Sent = 2, Received = 2, Lost = 0 (0% loss),\nMinimum = 2ms, Maximum = 4ms, Average = 3ms\n"
        p_win = net_diag.parse_ping_output("192.168.1.1", win_ping, 0)
        self.assertTrue(p_win.reachable)
        self.assertEqual(p_win.loss_pct, 0.0)
        self.assertEqual(p_win.avg_ms, 3.0)

        lin_ping = "2 packets transmitted, 2 received, 0% packet loss\nrtt min/avg/max/mdev = 1.2/2.5/3.8/0.4 ms\n"
        p_lin = net_diag.parse_ping_output("1.1.1.1", lin_ping, 0)
        self.assertTrue(p_lin.reachable)
        self.assertEqual(p_lin.avg_ms, 2.5)

    def test_osi_diagnosis_isolates_dns_vs_gateway_vs_port(self) -> None:
        ok_gw = net_diag.PingResult("192.168.1.1", True, 0.0, 2.0, "0% loss, avg 2.0 ms")
        ok_ext = net_diag.PingResult("1.1.1.1", True, 0.0, 12.0, "0% loss, avg 12.0 ms")

        bad_dns = net_diag.DnsResult("broken.local", False, [], 4.0, "Name or service not known")
        d_dns = net_diag.diagnose("192.168.1.42", "192.168.1.1", ok_gw, ok_ext, bad_dns, [])
        self.assertEqual(d_dns.verdict, "FAULT")
        self.assertIn("DNS", d_dns.layer)

        ok_dns = net_diag.DnsResult("github.com", True, ["140.82.121.4"], 5.0)
        closed = [net_diag.PortCheck("140.82.121.4", 443, False, 2000.0, "filtered/timeout")]
        d_port = net_diag.diagnose("192.168.1.42", "192.168.1.1", ok_gw, ok_ext, ok_dns, closed)
        self.assertEqual(d_port.verdict, "FAULT")
        self.assertIn("Layer 4", d_port.layer)

        open_port = [net_diag.PortCheck("140.82.121.4", 443, True, 18.0, "open")]
        d_ok = net_diag.diagnose("192.168.1.42", "192.168.1.1", ok_gw, ok_ext, ok_dns, open_port)
        self.assertEqual(d_ok.verdict, "HEALTHY")


class TestCidrCheck(unittest.TestCase):
    def test_lab01_addressing_csv_passes_and_reports_free_space(self) -> None:
        csv_path = ROOT / "labs" / "01-two-site-ospf" / "addressing-plan.csv"
        entries = cidr_check.load_csv_entries(csv_path)
        rep = cidr_check.validate_plan(entries, str(csv_path), base_cidr="192.168.10.0/24")
        self.assertEqual(rep.entries_checked, 3)
        self.assertEqual(rep.findings, [])
        self.assertIn("192.168.10.128/25", rep.free_blocks)

    def test_catches_overlap_bad_gateway_host_bits_and_capacity(self) -> None:
        entries = [
            cidr_check.SubnetEntry("Sales", "192.168.10.0/25", gateway="192.168.10.0", needed_hosts=200),
            cidr_check.SubnetEntry("IT-Overlap", "192.168.10.64/26", gateway="192.168.99.1"),
            cidr_check.SubnetEntry("BadHostBits", "192.168.20.5/24"),
        ]
        rep = cidr_check.validate_plan(entries, "broken", base_cidr="192.168.10.0/24")
        ids = {f.rule_id for f in rep.findings}
        self.assertIn("CIDR-OVERLAP-001", ids)
        self.assertIn("CIDR-GW-001", ids)
        self.assertIn("CIDR-CAPACITY-001", ids)
        self.assertIn("CIDR-SYNTAX-001", ids)


if __name__ == "__main__":
    unittest.main()
