"""FortiManager workspace locking, the pending-change guard and push modes."""
import contextlib
import os
import unittest
from unittest import mock

from lib import actions, config
from lib.fortimanager import FortiManagerClient, FortiManagerError, Target

BASE_ENV = {"FMG_URL": "https://fmg.test", "FMG_API_KEY": "k", "FMG_QUARANTINE_GROUP": "OT-Q",
            "FMG_INSTALL_TIMEOUT": "5"}


class RpcFMG(FortiManagerClient):
    """Real client logic, scripted JSON-RPC responses."""

    def __init__(self, workspace_mode="disabled", fail_on=None):
        super().__init__("https://fmg.test", api_key="k")
        self.calls = []
        self.mode = workspace_mode
        self.fail_on = fail_on or set()

    def _rpc(self, method, url_path, data=None, authenticated=True, extra=None):
        self.calls.append((method, url_path))
        if url_path in self.fail_on:
            raise FortiManagerError(f"FortiManager error -10: failed\nURL: {url_path}")
        if url_path == "/cli/global/system/global":
            return {"workspace-mode": self.mode}
        return {}


class Workspace(unittest.TestCase):
    def test_disabled_mode_does_not_lock(self):
        fmg = RpcFMG("disabled")
        with fmg.workspace("auto"):
            pass
        self.assertFalse(any("workspace" in p for _, p in fmg.calls))

    def test_workspace_mode_locks_commits_unlocks_in_order(self):
        fmg = RpcFMG("normal")
        with fmg.workspace("auto"):
            fmg._rpc("update", "/pm/config/adom/root/obj/firewall/addrgrp/OT-Q")
        ws = [p.rsplit("/", 1)[-1] for _, p in fmg.calls if "/workspace/" in p]
        self.assertEqual(ws, ["lock", "commit", "unlock"])

    def test_error_unlocks_without_commit(self):
        fmg = RpcFMG("normal")
        with self.assertRaises(RuntimeError):
            with fmg.workspace("auto"):
                raise RuntimeError("boom")
        ws = [p.rsplit("/", 1)[-1] for _, p in fmg.calls if "/workspace/" in p]
        self.assertEqual(ws, ["lock", "unlock"])

    def test_lock_conflict_is_explained(self):
        fmg = RpcFMG("normal", fail_on={"/dvmdb/adom/root/workspace/lock"})
        with self.assertRaises(FortiManagerError) as ctx:
            with fmg.workspace("auto"):
                self.fail("must not enter")
        self.assertIn("Could not lock ADOM", str(ctx.exception))

    def test_workflow_mode_refused(self):
        with self.assertRaises(FortiManagerError):
            with RpcFMG("workflow").workspace("auto"):
                pass

    def test_int_mode_and_off_setting(self):
        self.assertEqual(RpcFMG(1).workspace_mode(), "normal")
        fmg = RpcFMG("normal")
        with fmg.workspace("off"):
            pass
        self.assertFalse(any("workspace" in p for _, p in fmg.calls))


class PendingReason(unittest.TestCase):
    def _fmg(self, dev):
        fmg = RpcFMG()
        fmg._rpc = lambda *a, **k: dev
        return fmg

    def test_states(self):
        self.assertIsNone(self._fmg({"db_status": "nomod", "conf_status": "insync"}).device_pending_reason("fgt"))
        self.assertIn("uninstalled changes", self._fmg({"db_status": 2, "conf_status": 1}).device_pending_reason("fgt"))
        self.assertIn("out of sync", self._fmg({"db_status": "nomod", "conf_status": "outofsync"}).device_pending_reason("fgt"))
        self.assertTrue(self._fmg({}).device_pending_reason("fgt").startswith("unknown"))


class EmptyPackage(unittest.TestCase):
    """FortiManagerClient.empty_package_reason against scripted package/policy data."""

    def _fmg(self, pkgs, policies=None, policy_error=None):
        fmg = RpcFMG()

        def rpc(method, url_path, data=None, authenticated=True, extra=None):
            if url_path == "/pm/pkg/adom/root":
                return pkgs
            if url_path.endswith("/firewall/policy"):
                fmg.policy_path = url_path
                if policy_error:
                    raise FortiManagerError(policy_error)
                return policies
            return {}
        fmg._rpc = rpc
        return fmg

    PKGS = [{"name": "default", "type": "pkg", "scope member": [{"name": "lab-fw", "vdom": "root"}]}]

    def test_normal_package_is_fine(self):
        pols = [{"name": "OT-Q-Block"}, {"name": "LAN-to-WAN"}]
        self.assertIsNone(self._fmg(self.PKGS, pols).empty_package_reason("lab-fw", "OT-Q"))

    def test_empty_package_blocks(self):
        reason = self._fmg(self.PKGS, []).empty_package_reason("lab-fw", "OT-Q")
        self.assertIn("no firewall policies", reason)
        self.assertIn("'default'", reason)

    def test_not_found_counts_as_empty(self):
        fmg = self._fmg(self.PKGS, policy_error="FortiManager error -3: Object does not exist")
        self.assertIn("no firewall policies", fmg.empty_package_reason("lab-fw", "OT-Q"))

    def test_only_quarantine_rules_blocks(self):
        pols = [{"name": "OT-Q-Block"}, {"name": "OT-Q-Inbound-Block"}]
        reason = self._fmg(self.PKGS, pols).empty_package_reason("lab-fw", "OT-Q")
        self.assertIn("only the quarantine deny policies", reason)

    def test_package_in_folder_is_found(self):
        pkgs = [{"name": "Sites", "type": "folder", "subobj": [
            {"name": "other", "type": "pkg", "scope member": [{"name": "fgt-2"}]},
            {"name": "lab", "type": "pkg", "scope member": [{"name": "lab-fw"}]}]}]
        fmg = self._fmg(pkgs, [])
        self.assertIsNotNone(fmg.empty_package_reason("lab-fw", "OT-Q"))
        self.assertEqual(fmg.policy_path, "/pm/config/adom/root/pkg/Sites/lab/firewall/policy")

    def test_no_assigned_package_is_fine(self):
        self.assertIsNone(self._fmg(self.PKGS, []).empty_package_reason("other-fw", "OT-Q"))

    def test_read_errors_are_unknown(self):
        fmg = self._fmg(self.PKGS, policy_error="FortiManager error -11: No permission")
        self.assertTrue(fmg.empty_package_reason("lab-fw", "OT-Q").startswith("unknown"))

    def test_only_the_quarantine_block_blocks(self):
        pols = [{"policyid": 3, "_policy_block": "OT-Q-Rules"}]
        self.assertIn("only the quarantine", self._fmg(self.PKGS, pols).empty_package_reason("lab-fw", "OT-Q"))

    def test_vdom_is_respected(self):
        pkgs = [{"name": "p-ot", "type": "pkg", "scope member": [{"name": "fw", "vdom": "ot"}]},
                {"name": "p-root", "type": "pkg", "scope member": [{"name": "fw", "vdom": "root"}]}]
        fmg = self._fmg(pkgs, [])
        self.assertEqual(fmg.device_package("fw", "root"), "p-root")
        self.assertEqual(fmg.device_package("fw", "ot"), "p-ot")


class TargetDiscovery(unittest.TestCase):
    """quarantine_targets: the packages decide which firewalls get the quarantine."""

    def _fmg(self, pkgs, pkg_policies, blocks=None):
        fmg = RpcFMG()
        blocks = blocks or {}

        def rpc(method, url_path, data=None, authenticated=True, extra=None):
            if url_path == "/pm/pkg/adom/root":
                return pkgs
            if url_path == "/pm/pblock/adom/root":
                return [{"name": n, "oid": i} for i, n in enumerate(blocks, 1)]
            if "/pblock/" in url_path:
                return blocks[url_path.split("/pblock/")[1].split("/")[0]]
            if "/pkg/" in url_path:
                return pkg_policies.get(url_path.split("/pkg/")[1].rsplit("/firewall", 1)[0], [])
            return {}
        fmg._rpc = rpc
        return fmg

    DENY_OUT = {"name": "OT-Q-Block", "action": "deny", "srcaddr": ["OT-Q"], "dstaddr": ["all"]}

    def test_direct_rules_and_policy_block_are_both_found(self):
        pkgs = [{"name": "hall1", "type": "pkg", "scope member": [{"name": "FGT-1", "vdom": "root"}]},
                {"name": "Sites", "type": "folder", "subobj": [
                    {"name": "hall2", "type": "pkg", "scope member": [{"name": "FGT-2", "vdom": "ot"},
                                                                      {"name": "FGT-3", "vdom": "root"}]}]},
                {"name": "office", "type": "pkg", "scope member": [{"name": "FGT-IT", "vdom": "root"}]},
                {"name": "unused", "type": "pkg"}]
        pols = {"hall1": [self.DENY_OUT, {"name": "LAN", "action": "accept", "srcaddr": ["all"]}],
                "Sites/hall2": [{"policyid": 9, "_policy_block": "OT-Q-Rules"}],
                "office": [{"name": "LAN", "action": "accept", "srcaddr": ["all"]}],
                "unused": [self.DENY_OUT]}
        fmg = self._fmg(pkgs, pols, blocks={"OT-Q-Rules": [self.DENY_OUT]})
        got = [(t.device, t.vdom, t.package) for t in fmg.quarantine_targets("OT-Q")]
        self.assertEqual(got, [("FGT-1", "root", "hall1"), ("FGT-2", "ot", "Sites/hall2"),
                               ("FGT-3", "root", "Sites/hall2")])

    def test_accept_rule_with_group_does_not_count(self):
        pkgs = [{"name": "p", "type": "pkg", "scope member": [{"name": "FGT-1"}]}]
        pols = {"p": [{"name": "x", "action": "accept", "srcaddr": ["OT-Q"]}]}
        self.assertEqual(self._fmg(pkgs, pols).quarantine_targets("OT-Q"), [])

    def test_target_label(self):
        self.assertEqual(Target("fw", "root").label, "fw")
        self.assertEqual(Target("fw", "ot").label, "fw/ot")


class PolicyBlockSetup(unittest.TestCase):
    def _fmg(self, blocks=None, block_rules=None, pkg_rules=None):
        fmg = RpcFMG()
        state = {"blocks": list(blocks or []), "block_rules": list(block_rules or []),
                 "pkg": list(pkg_rules or []), "calls": []}
        fmg.state = state

        def rpc(method, url_path, data=None, authenticated=True, extra=None):
            state["calls"].append((method, url_path, data, extra))
            if url_path == "/pm/pblock/adom/root":
                if method == "add":
                    state["blocks"].append({"name": data["name"], "oid": 77}); return {}
                return state["blocks"]
            if "/pblock/" in url_path:
                if method == "add":
                    state["block_rules"].append(data); return {}
                return state["block_rules"]
            if url_path.endswith("/pkg/lab/firewall/policy"):
                if method == "add":
                    state["pkg"].append({"policyid": 50, **data}); return {"policyid": 50}
                return state["pkg"]
            return {}
        fmg._rpc = rpc
        return fmg

    def test_block_created_with_both_rules(self):
        fmg = self._fmg()
        res = fmg.ensure_quarantine_block("OT-Q")
        self.assertTrue(res["created"])
        self.assertEqual(res["rules_added"], ["OT-Q-Block", "OT-Q-Inbound-Block"])
        out_rule, in_rule = fmg.state["block_rules"]
        self.assertEqual((out_rule["srcaddr"], out_rule["action"], out_rule["logtraffic"]), (["OT-Q"], "deny", "all"))
        self.assertEqual(in_rule["dstaddr"], ["OT-Q"])
        res2 = fmg.ensure_quarantine_block("OT-Q")                  # idempotent
        self.assertEqual((res2["created"], res2["rules_added"]), (False, []))

    def test_attach_inserts_block_and_moves_it_to_the_top(self):
        fmg = self._fmg(blocks=[{"name": "OT-Q-Rules", "oid": 77}], pkg_rules=[{"policyid": 1, "name": "LAN"}])
        self.assertEqual(fmg.attach_block("lab", "OT-Q"), "attached")
        adds = [c for c in fmg.state["calls"] if c[0] == "add"]
        self.assertEqual(adds[0][2], {"_policy_block": 77})
        moves = [c for c in fmg.state["calls"] if c[0] == "move"]
        self.assertEqual((moves[0][1].rsplit("/", 1)[-1], moves[0][3]), ("50", {"option": "before", "target": "1"}))

    def test_attach_is_idempotent(self):
        fmg = self._fmg(blocks=[{"name": "OT-Q-Rules", "oid": 77}],
                        pkg_rules=[{"policyid": 5, "_policy_block": "OT-Q-Rules"}, {"policyid": 1, "name": "LAN"}])
        self.assertEqual(fmg.attach_block("lab", "OT-Q"), "present")
        self.assertFalse([c for c in fmg.state["calls"] if c[0] in ("add", "move")])


class FakeFMG:
    """Stand-in for FortiManagerClient used by lib.actions."""

    def __init__(self, pending=None, install_state="done", status="added", empty=None,
                 devices=("FGT-LAB",), per=None):
        self.pending, self.install_state, self.status, self.empty = pending, install_state, status, empty
        self.devices = list(devices)
        self.per = per or {}                 # device -> {"pending"|"empty"|"install": value}
        self.events = []
        self.change_targets = None
        self.installed = []

    def _val(self, device, key, default):
        return self.per.get(device, {}).get(key, default)

    def __enter__(self): return self
    def __exit__(self, *a): pass
    def quarantine_targets(self, group): return [Target(d, "root", f"pkg-{d}") for d in self.devices]
    def device_package(self, device, vdom=""): return f"pkg-{device}"
    def device_pending_reason(self, device):
        self.events.append("precheck"); return self._val(device, "pending", self.pending)
    def empty_package_reason(self, device, group, vdom="", package=""):
        self.events.append("pkgcheck"); return self._val(device, "empty", self.empty)

    @contextlib.contextmanager
    def workspace(self, setting):
        self.events.append("lock")
        handle = mock.Mock()
        handle.commit.side_effect = lambda: self.events.append("commit")
        yield handle
        self.events.append("unlock")

    def add_to_quarantine_group(self, ip, group, asset, finding, targets=()):
        self.events.append("change"); self.change_targets = targets
        return {"status": self.status, "object": f"OT-Q-{ip}"}

    def remove_from_quarantine_group(self, ip, group, targets=()):
        self.events.append("change"); self.change_targets = targets
        return {"status": "removed", "objects": [f"OT-Q-{ip}"]}

    def install_device_and_wait(self, device_name="", vdom="", timeout=0):
        self.events.append("install"); self.installed.append((device_name, vdom))
        return self._val(device_name, "install", self.install_state)


class Actions(unittest.TestCase):
    def run_q(self, fmg, env=None, **kw):
        with mock.patch.dict(os.environ, {**BASE_ENV, **(env or {})}, clear=True), \
             mock.patch.object(config, "build_fmg", return_value=fmg):
            return actions.quarantine("10.0.0.42", "PLC", "f1", **kw)

    def test_clean_device_is_pushed_after_commit_while_locked(self):
        fmg = FakeFMG()
        out = self.run_q(fmg)
        self.assertTrue(out.enforced)
        self.assertEqual(out.push, "done")
        self.assertEqual(fmg.events, ["precheck", "pkgcheck", "lock", "change", "commit", "install", "unlock"])

    EMPTY = "policy package 'default' for 'FGT-LAB' contains no firewall policies"

    def test_empty_package_blocks_push_even_with_push_anyway(self):
        for kw in ({}, {"push_anyway": True}):
            fmg = FakeFMG(empty=self.EMPTY)
            out = self.run_q(fmg, **kw)
            self.assertEqual(out.push, "blocked")
            self.assertFalse(out.enforced)
            self.assertNotIn("install", fmg.events)
            self.assertIn("no firewall policies", out.detail)

    def test_empty_package_guard_can_be_turned_off(self):
        fmg = FakeFMG(empty=self.EMPTY)
        out = self.run_q(fmg, env={"FMG_EMPTY_PACKAGE_GUARD": "false"})
        self.assertTrue(out.enforced)
        self.assertNotIn("pkgcheck", fmg.events)

    def test_unknown_package_state_does_not_block(self):
        out = self.run_q(FakeFMG(empty="unknown: could not read policy packages"))
        self.assertTrue(out.enforced)

    def test_push_now_refuses_empty_package(self):
        fmg = FakeFMG(empty=self.EMPTY)
        with mock.patch.dict(os.environ, BASE_ENV, clear=True), \
             mock.patch.object(config, "build_fmg", return_value=fmg):
            out = actions.push_now("QUARANTINE", "10.0.0.42")
        self.assertEqual(out.push, "blocked")
        self.assertNotIn("install", fmg.events)

    def test_other_pending_changes_hold_the_push(self):
        fmg = FakeFMG(pending="FortiManager already holds other uninstalled changes for this device")
        out = self.run_q(fmg)
        self.assertFalse(out.enforced)
        self.assertEqual(out.push, "held")
        self.assertNotIn("install", fmg.events)
        self.assertIn("other uninstalled changes", out.detail)

    def test_push_anyway_and_guard_off(self):
        fmg = FakeFMG(pending="FortiManager already holds other uninstalled changes")
        self.assertTrue(self.run_q(fmg, push_anyway=True).enforced)
        fmg2 = FakeFMG(pending="x")
        out = self.run_q(fmg2, env={"FMG_PUSH_GUARD": "off"})
        self.assertTrue(out.enforced)
        self.assertNotIn("precheck", fmg2.events)

    def test_unknown_status_does_not_block(self):
        out = self.run_q(FakeFMG(pending="unknown: not reported"))
        self.assertTrue(out.enforced)

    def test_failed_install_is_not_enforced(self):
        out = self.run_q(FakeFMG(install_state="error"))
        self.assertFalse(out.enforced)
        self.assertIn("NOT active", out.detail)

    def test_auto_install_off(self):
        fmg = FakeFMG()
        out = self.run_q(fmg, env={"FMG_AUTO_INSTALL": "false"})
        self.assertEqual(out.push, "skipped")
        self.assertNotIn("install", fmg.events)

    def test_already_member_does_nothing(self):
        fmg = FakeFMG(status="already_member")
        out = self.run_q(fmg)
        self.assertFalse(out.changed)
        self.assertNotIn("install", fmg.events)

    def test_direct_push_only_touches_fortigate(self):
        fmg, fgt = FakeFMG(pending="other changes"), mock.Mock()
        fgt.add_to_addrgrp.return_value = {"status": "added", "object": "OT-Q-10_0_0_42"}
        env = {"FMG_PUSH_MODE": "direct", "FGT_URL": "https://fgt.test", "FGT_API_KEY": "t"}
        with mock.patch.object(config, "build_fgt", return_value=fgt):
            out = self.run_q(fmg, env=env)
        self.assertTrue(out.enforced)
        self.assertEqual(out.push, "direct")
        self.assertNotIn("install", fmg.events)
        self.assertNotIn("precheck", fmg.events)          # guard irrelevant: nothing else is pushed
        fgt.add_to_addrgrp.assert_called_once_with("10.0.0.42", "OT-Q", "PLC", "f1")

    def test_direct_push_requires_fortigate_credentials(self):
        with self.assertRaises(actions.ActionError):
            self.run_q(FakeFMG(), env={"FMG_PUSH_MODE": "direct"})

    def test_protected_ip_refused_before_any_change(self):
        fmg = FakeFMG()
        with self.assertRaises(actions.ActionError):
            self.run_q(fmg, env={"PROTECTED_IPS": "10.0.0.0/24"})
        self.assertEqual(fmg.events, [])

    # ── several firewalls ────────────────────────────────────────────────────

    def test_all_targets_get_the_change_and_the_install(self):
        fmg = FakeFMG(devices=("FGT-A", "FGT-B"))
        out = self.run_q(fmg)
        self.assertTrue(out.enforced)
        self.assertEqual(out.push, "done")
        self.assertEqual(fmg.installed, [("FGT-A", "root"), ("FGT-B", "root")])
        self.assertEqual([t.device for t in fmg.change_targets], ["FGT-A", "FGT-B"])
        self.assertEqual(out.device, "FGT-A, FGT-B")
        self.assertIn("2 of 2 firewalls", out.detail)

    def test_one_failing_target_means_not_enforced(self):
        fmg = FakeFMG(devices=("FGT-A", "FGT-B"), per={"FGT-B": {"install": "error"}})
        out = self.run_q(fmg)
        self.assertFalse(out.enforced)
        self.assertEqual(out.push, "error")
        self.assertIn("1 of 2 firewalls", out.detail)
        self.assertEqual([(r.target.device, r.push) for r in out.targets], [("FGT-A", "done"), ("FGT-B", "error")])

    def test_guards_apply_per_target(self):
        fmg = FakeFMG(devices=("FGT-A", "FGT-B", "FGT-C"),
                      per={"FGT-B": {"pending": "FortiManager already holds other uninstalled changes"},
                           "FGT-C": {"empty": "policy package 'x' contains no firewall policies"}})
        out = self.run_q(fmg)
        self.assertEqual(fmg.installed, [("FGT-A", "root")])          # only the clean one
        self.assertEqual(out.push, "blocked")                          # worst state is reported
        self.assertEqual([r.push for r in out.targets], ["done", "held", "blocked"])
        out2 = self.run_q(FakeFMG(devices=("FGT-A", "FGT-B"),
                                  per={"FGT-B": {"pending": "other changes"}}), push_anyway=True)
        self.assertTrue(out2.enforced)

    def test_no_target_found(self):
        fmg = FakeFMG(devices=())
        out = self.run_q(fmg)
        self.assertEqual(out.push, "no_device")
        self.assertFalse(out.enforced)
        self.assertIn("--setup-fm", out.detail)

    def test_explicit_targets_override_discovery(self):
        fmg = FakeFMG(devices=("ignored",))
        out = self.run_q(fmg, env={"FMG_TARGETS": "FGT-X, FGT-Y/ot"})
        self.assertEqual(fmg.installed, [("FGT-X", "root"), ("FGT-Y", "ot")])
        self.assertEqual(out.device, "FGT-X, FGT-Y/ot")

    def test_legacy_device_name_still_works(self):
        fmg = FakeFMG(devices=("ignored",))
        self.run_q(fmg, env={"FMG_DEVICE_NAME": "FGT-OLD"})
        self.assertEqual(fmg.installed, [("FGT-OLD", "root")])

    def test_release(self):
        fmg = FakeFMG()
        with mock.patch.dict(os.environ, BASE_ENV, clear=True), \
             mock.patch.object(config, "build_fmg", return_value=fmg):
            out = actions.release("10.0.0.42")
        self.assertEqual((out.status, out.enforced), ("removed", True))


if __name__ == "__main__":
    unittest.main()
