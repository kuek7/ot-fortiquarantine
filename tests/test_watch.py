"""Watch mode: baseline, rules, approval queue, auto-quarantine safety limits."""
import os
import shutil
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

from lib import actions, notify, watch
from lib.models import Asset, Finding

ENV = {"FMG_URL": "https://fmg.test", "FMG_API_KEY": "k", "OT_URL": "https://10.9.9.9"}


def finding(fid, ip="10.0.0.42", criticality="Medium", sev="High"):
    src = Asset("a" + fid, f"plc-{fid}", [ip], criticality=criticality, purdue_level=1)
    return Finding(id=fid, finding_type="policy_finding", severity=sev, title="Unauthorized write",
                   description="", first_seen="", last_seen="", source_asset=src)


class FakeOT:
    def __init__(self):
        self.summaries, self.details = [], {}

    def add(self, fid, sev="High", title="Unauthorized write", **kw):
        self.summaries.insert(0, {"id": fid, "severity": sev, "policyTitle": title, "status": "Active"})
        self.details[fid] = finding(fid, sev=sev, **kw)

    def list_findings_for_watch(self, limit):
        return list(self.summaries)

    def get_finding(self, fid):
        return self.details[fid]


def outcome(ip, enforced=True):
    return actions.Outcome("QUARANTINE", ip, "added", enforced, "done" if enforced else "error",
                           detail="Config pushed.")


class WatchTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.store = watch.StateStore(Path(self.tmp) / "state.json")
        self.ot = FakeOT()
        self.sent = []
        self.env = mock.patch.dict(os.environ, ENV, clear=True)
        self.env.start()
        self.notify = mock.patch.object(notify, "send", side_effect=lambda s, b, e=None: self.sent.append(s))
        self.notify.start()
        self.quarantine = mock.patch.object(actions, "quarantine", side_effect=lambda ip, *a, **k: outcome(ip))
        self.q = self.quarantine.start()

    def tearDown(self):
        mock.patch.stopall()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def watcher(self, **kw):
        return watch.Watcher(watch.Settings(**kw), self.store, ot_factory=lambda: self.ot)

    def test_first_run_is_baseline_only(self):
        self.ot.add("old1"); self.ot.add("old2")
        w = self.watcher()
        self.assertEqual(w.cycle()["baseline"], 2)
        self.assertEqual(w.cycle()["new"], 0)
        self.assertEqual(self.sent, [])
        self.ot.add("new1")
        self.assertEqual(w.cycle()["pending"], 1)
        self.q.assert_not_called()

    def test_approve_flow(self):
        w = self.watcher(); w.cycle()
        self.ot.add("f1")
        w.cycle()
        [p] = watch.list_pending(self.store)
        self.assertEqual((p["ip"], p["status"]), ("10.0.0.42", "pending"))
        self.assertTrue(any("Approval needed" in s for s in self.sent))
        out = watch.approve(self.store, p["id"], "alice")
        self.assertTrue(out.enforced)
        self.assertEqual(watch.list_pending(self.store), [])
        self.assertEqual(watch.get_pending(self.store, p["id"])["status"], "approved")
        with self.assertRaises(watch.ApprovalError):
            watch.approve(self.store, p["id"], "bob")           # no double approval

    def test_reject_and_no_realert(self):
        w = self.watcher(); w.cycle()
        self.ot.add("f1"); w.cycle()
        [p] = watch.list_pending(self.store)
        watch.reject(self.store, p["id"], "alice", "maintenance window")
        self.assertEqual(w.cycle()["new"], 0)                    # same finding is not raised again
        self.q.assert_not_called()

    def test_severity_and_policy_filters(self):
        w = self.watcher(min_severity="critical", policies=("write",)); w.cycle()
        self.ot.add("low", sev="High")
        self.ot.add("other", sev="Critical", title="Port scan")
        self.ot.add("hit", sev="Critical", title="Unauthorized write")
        summary = w.cycle()
        self.assertEqual((summary["skipped"], summary["pending"]), (2, 1))

    def test_auto_mode_respects_criticality_and_rate_limit(self):
        w = self.watcher(mode="auto", auto_max_per_hour=2, include_existing=True)
        self.ot.add("crit", ip="10.0.0.5", criticality="High")
        for i in range(3):
            self.ot.add(f"a{i}", ip=f"10.0.1.{i + 1}")
        w.cycle()
        self.assertEqual(self.q.call_count, 2)                   # capped at 2 per hour
        pending = {p["finding_id"]: p for p in watch.list_pending(self.store)}
        self.assertIn("crit", pending)                           # high criticality → approval
        self.assertIn("criticality", pending["crit"]["note"])
        self.assertEqual(len(pending), 2)                        # 1 critical + 1 over the limit

    def test_auto_policies_in_approve_mode(self):
        w = self.watcher(auto_policies=("unknown device",), include_existing=True)
        self.ot.add("x1", title="Unknown device detected", ip="10.0.2.1")
        self.ot.add("x2", title="Unauthorized write", ip="10.0.2.2")
        w.cycle()
        self.q.assert_called_once()
        self.assertEqual(len(watch.list_pending(self.store)), 1)

    def test_protected_ip_is_never_queued(self):
        os.environ["PROTECTED_IPS"] = "10.0.0.0/24"
        w = self.watcher(mode="auto", include_existing=True)
        self.ot.add("p1", ip="10.0.0.42")
        w.cycle()
        self.q.assert_not_called()
        self.assertEqual(watch.list_pending(self.store), [])
        self.assertTrue(any("Protected asset" in s for s in self.sent))

    def test_notify_mode(self):
        w = self.watcher(mode="notify", include_existing=True)
        self.ot.add("n1")
        w.cycle()
        self.q.assert_not_called()
        self.assertEqual(watch.list_pending(self.store), [])
        self.assertEqual(len(self.sent), 1)

    def test_transient_error_is_retried(self):
        w = self.watcher(include_existing=True)
        self.ot.add("t1")
        real = self.ot.get_finding
        self.ot.get_finding = mock.Mock(side_effect=[OSError("timeout"), real("t1")])
        self.assertEqual(w.cycle()["skipped"], 1)
        self.assertEqual(w.cycle()["pending"], 1)

    def test_pending_expires(self):
        clock = [1000.0]
        w = watch.Watcher(watch.Settings(pending_hours=1, include_existing=True), self.store,
                          ot_factory=lambda: self.ot, now=lambda: clock[0])
        self.ot.add("e1"); w.cycle()
        clock[0] += 3601
        w.cycle()
        self.assertEqual(watch.list_pending(self.store), [])
        [p] = watch.list_pending(self.store, include_decided=True)
        self.assertEqual(p["status"], "expired")

    def test_state_dir_is_created(self):
        store = watch.StateStore(Path(self.tmp) / "does" / "not" / "exist" / "state.json")
        with store.transaction() as st:
            st["seen"]["x"] = 1.0
        self.assertEqual(store.load()["seen"], {"x": 1.0})
        self.assertFalse(store.lock_path.exists())

    def test_corrupt_state_is_not_silently_reset(self):
        Path(self.store.path).write_text("{not json", encoding="utf-8")
        with self.assertRaises(RuntimeError):
            self.watcher().cycle()

    def test_service_loop_stops(self):
        stop = threading.Event()
        w = self.watcher(interval=15)
        t = threading.Thread(target=w.run, args=(stop,))
        t.start()
        stop.set()
        t.join(timeout=5)
        self.assertFalse(t.is_alive())


if __name__ == "__main__":
    unittest.main()
