"""Behaviour tests for the FortiManager / FortiGate clients against in-memory fakes."""
import unittest

from lib.fortimanager import FortiManagerClient, FortiManagerError
from lib.fortigate import FortiGateClient, FortiGateError

GROUP = "OT-Quarantine"


class FakeFMG(FortiManagerClient):
    """FortiManagerClient whose JSON-RPC calls hit an in-memory ADOM."""

    def __init__(self, addresses: dict, members: list):
        super().__init__("https://fmg.test", api_key="token")
        self.addr = dict(addresses)          # name -> subnet (FMG list format)
        self.members = list(members)
        self.deleted = []

    def _get_device_name(self, hint_ip=""):
        return ""                            # skip device-db writes

    def _rpc(self, method, url_path, data=None, authenticated=True):
        name = url_path.rsplit("/", 1)[-1]
        if "/firewall/addrgrp" in url_path:
            if method == "get":
                return {"name": GROUP, "member": self.members or ["none"]}
            if method == "update":
                self.members = [m for m in data["member"] if m != "none"]
                return {}
        if "/firewall/address" in url_path:
            if method == "get":
                if name not in self.addr:
                    raise FortiManagerError("FortiManager error -3: Object does not exist")
                return {"name": name, "subnet": self.addr[name]}
            if method == "add":
                ip, _ = data["subnet"].split("/")
                self.addr[data["name"]] = [ip, "255.255.255.255"]
                return {}
            if method == "delete":
                self.deleted.append(name)
                self.addr.pop(name, None)
                return {}
        raise AssertionError(f"unexpected call {method} {url_path}")


def host(ip):
    return [ip, "255.255.255.255"]


class FortiManagerRelease(unittest.TestCase):
    def test_release_does_not_touch_similar_ips(self):
        fmg = FakeFMG(
            {"OT-Q-10_0_0_1": host("10.0.0.1"), "OT-Q-10_0_0_10": host("10.0.0.10"),
             "OT-Q-10_0_0_100": host("10.0.0.100"), "legacy-PLC": host("10.0.0.11")},
            ["OT-Q-10_0_0_1", "OT-Q-10_0_0_10", "OT-Q-10_0_0_100", "legacy-PLC"],
        )
        result = fmg.remove_from_quarantine_group("10.0.0.1", GROUP)
        self.assertEqual(result["objects"], ["OT-Q-10_0_0_1"])
        self.assertEqual(fmg.members, ["OT-Q-10_0_0_10", "OT-Q-10_0_0_100", "legacy-PLC"])
        self.assertEqual(fmg.deleted, ["OT-Q-10_0_0_1"])

    def test_release_legacy_object_is_not_deleted(self):
        fmg = FakeFMG({"OT-Q-PLC 1": host("10.0.0.5")}, ["OT-Q-PLC 1"])
        fmg.addr["shared-obj"] = host("10.0.0.6")
        fmg.members.append("shared-obj")
        fmg.remove_from_quarantine_group("10.0.0.6", GROUP)
        self.assertEqual(fmg.deleted, [])     # not our naming scheme -> leave it alone
        self.assertEqual(fmg.members, ["OT-Q-PLC 1"])

    def test_release_not_member(self):
        fmg = FakeFMG({"OT-Q-10_0_0_10": host("10.0.0.10")}, ["OT-Q-10_0_0_10"])
        self.assertEqual(fmg.remove_from_quarantine_group("10.0.0.1", GROUP)["status"], "not_member")


class FortiManagerQuarantine(unittest.TestCase):
    def test_adds_ip_based_object(self):
        fmg = FakeFMG({}, [])
        result = fmg.add_to_quarantine_group("10.0.0.42", GROUP, "PLC 7 / line A", "abc-123")
        self.assertEqual(result, {"status": "added", "object": "OT-Q-10_0_0_42", "group": GROUP})
        self.assertEqual(fmg.members, ["OT-Q-10_0_0_42"])

    def test_detects_existing_membership_under_legacy_name(self):
        fmg = FakeFMG({"OT-Q-PLC7": host("10.0.0.42")}, ["OT-Q-PLC7"])
        self.assertEqual(fmg.add_to_quarantine_group("10.0.0.42", GROUP)["status"], "already_member")

    def test_refuses_stale_object_with_wrong_ip(self):
        fmg = FakeFMG({"OT-Q-10_0_0_42": host("10.0.0.99")}, [])
        with self.assertRaises(FortiManagerError):
            fmg.add_to_quarantine_group("10.0.0.42", GROUP)
        self.assertEqual(fmg.members, [])

    def test_requires_credentials(self):
        with self.assertRaises(FortiManagerError):
            FortiManagerClient("https://fmg.test")

    def test_api_key_header(self):
        self.assertEqual(FakeFMG({}, [])._headers(), {"Authorization": "Bearer token"})


class FakeFGT(FortiGateClient):
    def __init__(self, addresses: dict, members: list):
        super().__init__("https://fgt.test", api_key="token")
        self.addr = dict(addresses)          # name -> "ip mask"
        self.members = list(members)
        self.deleted = []

    def _req(self, method, path, data=None):
        from urllib.parse import unquote
        name = unquote(path.rsplit("/", 1)[-1])
        if path.startswith("firewall/addrgrp"):
            if method == "GET":
                return {"results": [{"name": GROUP, "member": [{"name": m} for m in (self.members or ["none"])]}]}
            if method == "PUT":
                self.members = [m["name"] for m in data["member"] if m["name"] != "none"]
                return {}
        if path.startswith("firewall/address"):
            if method == "GET":
                if name not in self.addr:
                    raise FortiGateError("Entry Not Found", 404)
                return {"results": [{"name": name, "subnet": self.addr[name]}]}
            if method == "POST":
                self.addr[data["name"]] = data["subnet"].replace("/32", " 255.255.255.255")
                return {}
            if method == "DELETE":
                self.deleted.append(name)
                return {}
        raise AssertionError(f"unexpected call {method} {path}")


class FortiGateBehaviour(unittest.TestCase):
    def test_release_exact(self):
        fgt = FakeFGT({"OT-Q-10_0_0_1": "10.0.0.1 255.255.255.255",
                       "OT-Q-10_0_0_10": "10.0.0.10 255.255.255.255"},
                      ["OT-Q-10_0_0_1", "OT-Q-10_0_0_10"])
        result = fgt.remove_from_addrgrp("10.0.0.1", GROUP)
        self.assertEqual(result["objects"], ["OT-Q-10_0_0_1"])
        self.assertEqual(fgt.members, ["OT-Q-10_0_0_10"])

    def test_add_and_stale(self):
        fgt = FakeFGT({}, [])
        self.assertEqual(fgt.add_to_addrgrp("10.0.0.42", GROUP, "a very long asset name " * 5)["object"],
                         "OT-Q-10_0_0_42")
        stale = FakeFGT({"OT-Q-10_0_0_7": "10.0.0.8 255.255.255.255"}, [])
        with self.assertRaises(FortiGateError):
            stale.add_to_addrgrp("10.0.0.7", GROUP)

    def test_api_key_header(self):
        self.assertEqual(FakeFGT({}, [])._headers()["Authorization"], "Bearer token")


if __name__ == "__main__":
    unittest.main()
