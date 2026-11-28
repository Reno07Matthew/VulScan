import unittest
from scanner import extract_software_info, parse_ports, TOP_PORTS
from vulscan_risk import compute_risk_score, get_severity, get_remediation
from vulscan_geo import _is_private


class TestBannerParsing(unittest.TestCase):
    def test_openssh(self):
        info = extract_software_info("SSH-2.0-OpenSSH_8.2p1 Ubuntu-4ubuntu0.5")
        self.assertEqual((info["software"], info["version"]), ("OpenSSH", "8.2p1"))
        self.assertIn("openbsd:openssh:8.2p1", info["cpe_hint"])

    def test_http_server(self):
        info = extract_software_info("HTTP/1.1 200 OK\r\nServer: Apache/2.4.7 (Ubuntu)")
        self.assertEqual((info["software"], info["version"]), ("Apache", "2.4.7"))
        self.assertIn("apache:http_server:2.4.7", info["cpe_hint"])

    def test_ftp(self):
        info = extract_software_info("220 ProFTPD 1.3.5 Server ready")
        self.assertEqual((info["software"], info["version"]), ("ProFTPD", "1.3.5"))

    def test_empty(self):
        self.assertIsNone(extract_software_info("")["software"])


class TestParsePorts(unittest.TestCase):
    def test_default(self):
        self.assertEqual(parse_ports(None), TOP_PORTS)
        self.assertEqual(parse_ports("  "), TOP_PORTS)

    def test_list_and_range(self):
        self.assertEqual(parse_ports("443, 22,20-22"), [20, 21, 22, 443])

    def test_all(self):
        self.assertEqual(len(parse_ports("ALL")), 65535)

    def test_invalid(self):
        for bad in ["abc", "0", "70000", "1-70000", "5-x", ","]:
            with self.assertRaises(ValueError, msg=bad):
                parse_ports(bad)


class TestRisk(unittest.TestCase):
    def test_critical_cve_is_critical(self):
        self.assertEqual(get_severity(compute_risk_score(22, [9.8])), "CRITICAL")

    def test_open_telnet_without_cve_is_not_low(self):
        self.assertIn(get_severity(compute_risk_score(23, [], weak_service=True)), ("HIGH", "CRITICAL"))

    def test_https_without_cve_is_low(self):
        self.assertEqual(get_severity(compute_risk_score(443, [])), "LOW")

    def test_cap_and_unknown_scores(self):
        self.assertEqual(compute_risk_score(23, [10.0]), 10.0)
        self.assertEqual(compute_risk_score(22, ["Unknown"]), 3.0)

    def test_vnc_remediation(self):
        self.assertEqual(get_remediation(5900)["service"], "VNC")


class TestPrivateIp(unittest.TestCase):
    def test_ranges(self):
        for ip in ["10.0.0.1", "172.16.5.4", "192.168.1.1", "127.0.0.1", "169.254.1.1", "100.64.0.1"]:
            self.assertTrue(_is_private(ip), ip)
        self.assertFalse(_is_private("8.8.8.8"))
        self.assertFalse(_is_private("*"))


if __name__ == "__main__":
    unittest.main()
