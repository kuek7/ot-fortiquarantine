"""FortiManager workspace locking, the pending-change guard and push modes."""
import contextlib
import os
import unittest
from unittest import mock

from lib import actions, config
from lib.fortimanager import FortiManagerClient, FortiManagerError

BASE_ENV = {"FMG_URL": "https://fmg.test", "FMG_API_KEY": "k", "FMG_QUARANTINE_GROUP": "OT-Q",
            "FMG_INSTALL_TIMEOUT": "5"}


class RpcFMG(FortiManagerClient):
    """Real client logic, scripted JSON-RPC responses."""

    def __init__(self, workspace_mode="disabled", fail_on=None):
        super().__init__("https://fmg.test", api_key="k")
        self.calls = []
        self.mode = workspace_mode
        self.fail_on = fail_on or set()

    def _rpc(self, method, url_path, data=None, authenticated=True):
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

        def rpc(method, url_path, data=None, authenticated=True):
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


class FakeFMG:
    """Stand-in for FortiManagerClient used by lib.actions."""

    def __init__(self, pending=None, install_state="done", status="added", empty=None):
        self.pending, self.install_state, self.status, self.empty = pending, install_state, status, empty
        self.events = []

    def __enter__(self): return self
    def __exit__(self, *a): pass
    def _get_device_name(self, hint_ip=""): return "FGT-LAB"
    def device_pending_reason(self, device): self.events.append("precheck"); return self.pending
    def empty_package_reason(self, device, group): self.events.append("pkgcheck"); return self.empty

    @contextlib.contextmanager
    def workspace(self, setting):
        self.events.append("lock")
        handle = mock.Mock()
        handle.commit.side_effect = lambda: self.events.append("commit")
        yield handle
        self.events.append("unlock")

    def add_to_quarantine_group(self, ip, group, asset, finding):
        self.events.append("change")
        return {"status": self.status, "object": f"OT-Q-{ip}"}

    def remove_from_quarantine_group(self, ip, group):
        self.events.append("change")
        return {"status": "removed", "objects": [f"OT-Q-{ip}"]}

    def install_device_and_wait(self, device_name="", timeout=0):
        self.events.append("install")
        return self.install_state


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

    def test_release(self):
        fmg = FakeFMG()
        with mock.patch.dict(os.environ, BASE_ENV, clear=True), \
             mock.patch.object(config, "build_fmg", return_value=fmg):
            out = actions.release("10.0.0.42")
        self.assertEqual((out.status, out.enforced), ("removed", True))


if __name__ == "__main__":
    unittest.main()
