import ssl
import unittest

from lib.netutil import (
    parse_ipv4, subnet_host_ip, address_object_name, protected_reason,
    validate_finding_id, make_ssl_context, object_comment,
)


class ParseIPv4(unittest.TestCase):
    def test_valid(self):
        self.assertEqual(parse_ipv4(" 10.0.0.42 "), "10.0.0.42")
        self.assertEqual(parse_ipv4("10.0.0.42/32"), "10.0.0.42")

    def test_rejects_networks_ipv6_and_garbage(self):
        for bad in ["10.0.0.0/8", "10.0.0.0/24", "fe80::1", "", "abc", "10.0.0.256",
                    "0.0.0.0", "127.0.0.1", "224.0.0.1", "255.255.255.255", "10.0.0.1; rm"]:
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                parse_ipv4(bad)


class SubnetHostIP(unittest.TestCase):
    def test_formats(self):
        self.assertEqual(subnet_host_ip(["10.0.0.1", "255.255.255.255"]), "10.0.0.1")   # FMG
        self.assertEqual(subnet_host_ip("10.0.0.1 255.255.255.255"), "10.0.0.1")         # FGT
        self.assertEqual(subnet_host_ip("10.0.0.1/32"), "10.0.0.1")
        self.assertEqual(subnet_host_ip("10.0.0.1"), "10.0.0.1")

    def test_networks_are_not_hosts(self):
        self.assertIsNone(subnet_host_ip(["10.0.0.0", "255.255.255.0"]))
        self.assertIsNone(subnet_host_ip("10.0.0.0/24"))
        self.assertIsNone(subnet_host_ip(""))
        self.assertIsNone(subnet_host_ip(None))

    def test_no_substring_matching(self):
        # The original bug: "10.0.0.1" in "10.0.0.10/32" is True.
        self.assertNotEqual(subnet_host_ip("10.0.0.10/32"), "10.0.0.1")
        self.assertNotEqual(subnet_host_ip(["10.0.0.100", "255.255.255.255"]), "10.0.0.1")


class Misc(unittest.TestCase):
    def test_object_name_is_ip_based(self):
        self.assertEqual(address_object_name("10.0.0.42"), "OT-Q-10_0_0_42")

    def test_comment_length(self):
        self.assertLessEqual(len(object_comment("x" * 400, "y" * 100)), 255)

    def test_protected(self):
        urls = ["https://10.0.0.222", "https://192.168.1.200:8443/", "https://fw.local"]
        self.assertIsNotNone(protected_reason("10.0.0.222", urls))
        self.assertIsNotNone(protected_reason("192.168.1.200", urls))
        self.assertIsNone(protected_reason("10.0.0.22", urls))
        self.assertIsNotNone(protected_reason("10.1.2.3", [], "10.1.0.0/16, 172.16.0.5"))
        self.assertIsNotNone(protected_reason("172.16.0.5", [], "10.1.0.0/16, 172.16.0.5"))
        self.assertIsNone(protected_reason("172.16.0.6", [], "10.1.0.0/16, 172.16.0.5, junk"))

    def test_finding_id(self):
        self.assertEqual(validate_finding_id("3f2b9c1e-0000-4abc-9def-1234567890ab"),
                         "3f2b9c1e-0000-4abc-9def-1234567890ab")
        for bad in ['x"} mutation {', "", "a b", "a" * 200]:
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                validate_finding_id(bad)

    def test_tls_context(self):
        self.assertEqual(make_ssl_context(False).verify_mode, ssl.CERT_NONE)
        strict = make_ssl_context(True)
        self.assertEqual(strict.verify_mode, ssl.CERT_REQUIRED)
        self.assertTrue(strict.check_hostname)


if __name__ == "__main__":
    unittest.main()
