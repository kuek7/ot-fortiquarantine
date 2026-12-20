"""Tests for finding/asset models and Tenable OT response mapping."""
import unittest

from lib.models import Asset, Finding
from lib.tenable_ot import TenableOTClient


def finding(src=None, dst=None, src_ip=None, dst_ip=None, ftype="event"):
    return Finding(id="f1", finding_type=ftype, severity="HIGH", title="t", description="",
                   first_seen="", last_seen="", source_asset=src, destination_asset=dst,
                   source_ip=src_ip, destination_ip=dst_ip)


class Models(unittest.TestCase):
    def test_purdue_level_zero_is_not_unknown(self):
        # Source at level 0 talking up to level 3: no IT->OT pivot reasoning should fire.
        src = Asset("a", "plc", ["10.0.0.1"], purdue_level=0)
        dst = Asset("b", "hmi", ["10.0.0.2"], purdue_level=3)
        _, role, reason = finding(src, dst).recommended_asset()
        self.assertEqual(role, "source")
        self.assertNotIn("Purdue 99", reason)
        self.assertNotIn("lower Purdue", reason)

    def test_unknown_purdue_does_not_claim_pivot(self):
        src = Asset("a", "x", ["10.0.0.1"])
        dst = Asset("b", "y", ["10.0.0.2"], purdue_level=1)
        _, _, reason = finding(src, dst).recommended_asset()
        self.assertNotIn("99", reason)

    def test_ip_only_finding_has_candidates(self):
        cands = finding(src_ip="10.0.0.5", dst_ip="10.0.0.6").candidate_assets()
        self.assertEqual([(a.primary_ip, r) for a, r in cands],
                         [("10.0.0.5", "source"), ("10.0.0.6", "destination")])

    def test_display_name_exact_ip(self):
        self.assertEqual(Asset("a", "plc-10.0.0.10", ["10.0.0.1"]).display_name, "plc-10.0.0.10 (10.0.0.1)")
        self.assertEqual(Asset("a", "plc 10.0.0.1", ["10.0.0.1"]).display_name, "plc 10.0.0.1")


class FakeOT(TenableOTClient):
    def __init__(self, response):
        super().__init__("https://ot.test", api_key="k")
        self.response = response

    def _gql(self, query, variables=None):
        return self.response


class TenableMapping(unittest.TestCase):
    def test_policy_finding_ip_lists_become_strings(self):
        ot = FakeOT({"policyFindings": {"nodes": [{
            "id": "p1", "severity": None, "srcIps": ["10.0.0.7", "10.0.0.8"], "dstIps": [],
        }]}})
        f = ot._get_policy_finding("p1")
        self.assertEqual(f.source_ip, "10.0.0.7")
        self.assertIsNone(f.destination_ip)
        self.assertEqual(f.severity, "UNKNOWN")

    def test_active_findings_filters_resolved(self):
        ot = FakeOT({"policyFindings": {"nodes": [
            {"id": "1", "status": "Active"}, {"id": "2", "status": "Resolved"},
            {"id": "3", "status": "Resurfaced"}]}})
        self.assertEqual([n["id"] for n in ot.list_active_findings_for_ip("10.0.0.1")], ["1", "3"])


if __name__ == "__main__":
    unittest.main()
