"""Syslog trigger: CEF parsing, framing, verification against the API, one decision per activation.

The messages below were captured from a real Tenable OT Security 4.8 appliance.
"""
import os
import shutil
import socket
import ssl
import subprocess
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

from lib import syslog_trigger as st
from lib.watch import StateStore, activation_key

INTRUSION = ("<10>Dec 20 11:24:39 10.0.0.222 CEF:0|Tenable|Tenable OT Security|4.8.68|119|Intrusion Detection|9|"
             "dvchost=Tenable OT Security rt=Dec 20 2026 11:24:39 duser=EWS-WIN11-OTLAB suser=kali proto=TCP "
             "dst=10.0.0.70 src=172.16.0.202 dpt=80 cn3Label=rule_sid cn3=1000015 cfp1Label=cluster_log_id "
             "cfp1=122943 externalId={id} cs6Label=policy_name cs6=OT-Lab PHP Attack — Intrusion Detection "
             "cat=NetworkThreats msg=[OT-LAB] (raw) diag.php request with recon command - web RCE")
FIRMWARE = ("<10>Dec 20 11:23:40 10.0.0.222 CEF:0|Tenable|Tenable OT Security|4.8.68|112|Change in Firmware Version|9|"
            "dvchost=Tenable OT Security suser=CPU412_CP443 rt=Dec 20 2026 11:23:40 cs1Label=value_change "
            "cs1=6.0.7->6.0.3 cfp1Label=cluster_log_id cfp1=122937 externalId=122937 cs6Label=policy_name "
            "cs6=Change in controller firmware version cat=ConfigurationEvents")
KEEPALIVE = ("<14>Dec 20 11:23:56 10.0.0.222 CEF:0|Tenable|Tenable OT Security|4.8.68|8888|KEEP_ALIVE|0|"
             "suser=OT-LAB msg=Keep Alive message from machine: OT-LAB.")
TEST_MSG = "<14>Dec 20 11:16:22 10.0.0.222 CEF:0|Tenable|Tenable OT Security|4.8.68|11|Test Activity|2| "

POLICY = "OT-Lab PHP Attack — Intrusion Detection"
FID = "c9597e3e-1052-40d4-99b0-c97a030b22ba"


class CefParsing(unittest.TestCase):
    def test_real_intrusion_event(self):
        c = st.parse_cef(INTRUSION.format(id=122943))
        self.assertEqual((c["vendor"], c["signature"], c["name"], c["severity"]),
                         ("Tenable", "119", "Intrusion Detection", "9"))
        e = c["ext"]
        self.assertEqual(e["externalId"], "122943")
        self.assertEqual(e["src"], "172.16.0.202")
        self.assertEqual(e["policy_name"], POLICY)                 # from cs6Label/cs6
        self.assertEqual(e["msg"], "[OT-LAB] (raw) diag.php request with recon command - web RCE")
        self.assertEqual(e["rt"], "Dec 20 2026 11:24:39")

    def test_keepalive_and_test_message(self):
        self.assertEqual(st.parse_cef(KEEPALIVE)["signature"], "8888")
        t = st.parse_cef(TEST_MSG)
        self.assertEqual((t["signature"], t["ext"]), ("11", {}))

    def test_escaped_pipe_in_header_and_equals_in_value(self):
        c = st.parse_cef(r"CEF:0|Ten\|able|P|1|5|Name|3|msg=a\=b c=d")
        self.assertEqual(c["vendor"], "Ten|able")
        self.assertEqual(c["ext"], {"msg": "a=b", "c": "d"})

    def test_not_cef(self):
        self.assertIsNone(st.parse_cef("<13>Dec 20 host hello world"))
        self.assertIsNone(st.parse_cef("CEF:0|only|three"))


class Framing(unittest.TestCase):
    def test_back_to_back_messages_without_terminator(self):
        f = st.Framer()
        msgs = f.feed(INTRUSION.format(id=1) + " " + INTRUSION.format(id=2) + " ")
        self.assertEqual(len(msgs), 1)                     # the last one may still be incomplete
        self.assertEqual(f.flush()[0].split("externalId=")[1][:1], "2")

    def test_newline_and_octet_counting(self):
        f = st.Framer()
        self.assertEqual(f.feed("<14>a\n<14>b\n"), ["<14>a", "<14>b"])
        body = "<14>Dec 20 11:23:56 x CEF:0|Tenable|P|1|8888|K|0|"
        self.assertEqual(f.feed(f"{len(body)} {body}"), [body])

    def test_split_across_reads(self):
        f = st.Framer()
        full = KEEPALIVE + "\n"
        self.assertEqual(f.feed(full[:30]), [])
        self.assertEqual(f.feed(full[30:]), [KEEPALIVE])


class FakeOT:
    def __init__(self, events=None, findings=None):
        self.events = events or {}
        self.findings = findings or {}
        self.event_calls = 0

    def get_event_by_log_id(self, log_id):
        self.event_calls += 1
        return self.events.get(log_id)

    def get_finding_state(self, fid):
        return self.findings.get(fid)


class FakeWatcher:
    def __init__(self, store):
        self.store = store
        self.decisions = []

    def _evaluate(self, ot, finding, mode="", source="watch"):
        self.decisions.append((finding["id"], mode, source))
        return "pending" if mode == "approve" else "auto"


def _event(log_id, fid=FID, policy=POLICY):
    return {"id": f"e{log_id}", "logId": log_id, "findingId": fid, "policy": {"title": policy}}


def _finding(status="Active", resolved=None):
    return {"id": FID, "status": status, "severity": "High", "policyTitle": POLICY, "resolvedOn": resolved}


class Trigger(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.store = StateStore(Path(self.tmp.name) / "state.json")
        self.watcher = FakeWatcher(self.store)
        self.ot = FakeOT({n: _event(n) for n in range(122943, 122960)}, {FID: _finding()})
        settings = st.TriggerSettings(allowed=("10.0.0.222",))
        self.trigger = st.SyslogTrigger(settings, self.watcher, ot_factory=lambda: self.ot,
                                        sleep=lambda s: None)

    def tearDown(self):
        self.tmp.cleanup()

    def send(self, msg, sender="10.0.0.222", mode="approve"):
        return self.trigger.process(msg, sender, mode)

    def test_many_raw_events_one_decision(self):
        results = [self.send(INTRUSION.format(id=n)) for n in range(122943, 122954)]
        self.assertEqual(results[0], "pending")
        self.assertEqual(set(results[1:]), {"already-handled"})
        self.assertEqual(self.watcher.decisions, [(FID, "approve", "syslog")])

    def test_port_decides_the_mode(self):
        self.send(INTRUSION.format(id=122943), mode="auto")
        self.assertEqual(self.watcher.decisions, [(FID, "auto", "syslog")])

    def test_resurfaced_violation_is_decided_again(self):
        self.send(INTRUSION.format(id=122943), mode="auto")
        self.ot.findings[FID] = _finding("Resurfaced", resolved="2026-12-20T12:00:00Z")
        self.assertEqual(self.send(INTRUSION.format(id=122944), mode="auto"), "auto")
        self.assertEqual(len(self.watcher.decisions), 2)

    def test_resolved_violation_is_ignored(self):
        self.ot.findings[FID] = _finding("Resolved")
        self.assertEqual(self.send(INTRUSION.format(id=122943)), "inactive")
        self.assertEqual(self.watcher.decisions, [])

    def test_forged_event_is_ignored(self):
        self.assertEqual(self.send(INTRUSION.format(id=99999999)), "unverified")
        self.assertEqual(self.watcher.decisions, [])

    def test_policy_mismatch_is_ignored(self):
        self.ot.events[122943] = _event(122943, policy="Some other policy")
        self.assertEqual(self.send(INTRUSION.format(id=122943)), "unverified")

    def test_unknown_sender_is_rejected_before_any_api_call(self):
        self.assertEqual(self.send(INTRUSION.format(id=122943), sender="10.0.0.99"), "rejected-sender")
        self.assertEqual(self.ot.event_calls, 0)

    def test_allowed_subnet(self):
        self.assertTrue(st.sender_allowed("10.0.0.5", ("10.0.0.0/24",)))
        self.assertFalse(st.sender_allowed("10.0.1.5", ("10.0.0.0/24",)))
        self.assertFalse(st.sender_allowed("10.0.0.5", ()))

    def test_keepalive_and_test_messages(self):
        self.assertEqual(self.send(KEEPALIVE), "keepalive")
        self.assertIsNotNone(self.trigger.last_keepalive)
        self.assertEqual(self.send(TEST_MSG), "test")
        self.assertEqual(self.ot.event_calls, 0)

    def test_event_not_yet_stored_is_retried(self):
        calls = {"n": 0}

        def late(log_id):
            calls["n"] += 1
            return _event(log_id) if calls["n"] >= 2 else None
        self.ot.get_event_by_log_id = late
        self.assertEqual(self.send(FIRMWARE.replace("122937", "122950").replace(
            "Change in controller firmware version", POLICY)), "pending")

    def test_failed_decision_allows_retry(self):
        self.watcher._evaluate = mock.Mock(side_effect=RuntimeError("FortiManager down"))
        with self.assertRaises(RuntimeError):
            self.send(INTRUSION.format(id=122943))
        self.watcher._evaluate = FakeWatcher(self.store)._evaluate
        self.assertEqual(self.send(INTRUSION.format(id=122944)), "pending")

    def test_shares_state_with_the_watcher(self):
        with self.store.transaction() as s:
            s["seen"][activation_key(_finding())] = time.time()
        self.assertEqual(self.send(INTRUSION.format(id=122943)), "already-handled")

    def test_keepalive_watchdog(self):
        now = [1000.0]
        trig = st.SyslogTrigger(st.TriggerSettings(allowed=("10.0.0.222",), keepalive_minutes=10),
                                self.watcher, ot_factory=lambda: self.ot, now=lambda: now[0])
        with mock.patch.object(st.notify, "send") as send:
            now[0] += 601
            trig.check_keepalive()
            trig.check_keepalive()
            self.assertEqual(send.call_count, 1)                   # alert once, not every minute


class Network(unittest.TestCase):
    """End to end over real sockets on localhost."""

    def test_tcp_and_udp_reach_the_trigger(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        store = StateStore(Path(tmp.name) / "s.json")
        watcher = FakeWatcher(store)
        ot = FakeOT({122943: _event(122943)}, {FID: _finding()})
        ports = []
        for _ in range(2):
            s = socket.socket(); s.bind(("127.0.0.1", 0)); ports.append(s.getsockname()[1]); s.close()
        trig = st.SyslogTrigger(st.TriggerSettings(bind="127.0.0.1", ports=((ports[0], "approve"), (ports[1], "auto")),
                                                   allowed=("127.0.0.1",), keepalive_minutes=0),
                                watcher, ot_factory=lambda: ot, sleep=lambda s: None)
        stop = threading.Event()
        t = threading.Thread(target=trig.serve, args=(stop,), daemon=True)
        t.start()
        self.addCleanup(stop.set)
        deadline = time.time() + 5
        while time.time() < deadline:
            try:
                c = socket.create_connection(("127.0.0.1", ports[1]), timeout=1)
                break
            except OSError:
                time.sleep(0.1)
        c.sendall((INTRUSION.format(id=122943) + " ").encode())    # no terminator, like Tenable OT
        u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        u.sendto(KEEPALIVE.encode(), ("127.0.0.1", ports[0]))
        deadline = time.time() + 6
        while time.time() < deadline and not (watcher.decisions and trig.last_keepalive):
            time.sleep(0.1)
        c.close(); u.close()
        self.assertEqual(watcher.decisions, [(FID, "auto", "syslog")])
        self.assertIsNotNone(trig.last_keepalive)


def _free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


@unittest.skipUnless(shutil.which("openssl"), "openssl not installed")
class Tls(unittest.TestCase):
    """TLS listener with a certificate generated at test time (no key material in the repo)."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        d = Path(self.tmp.name)
        self.cert, self.key = str(d / "syslog.crt"), str(d / "syslog.key")
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", self.key,
                        "-out", self.cert, "-days", "1", "-subj", "/CN=ot-fortiquarantine",
                        "-addext", "subjectAltName=IP:127.0.0.1",
                        "-addext", "basicConstraints=critical,CA:TRUE"],
                       check=True, capture_output=True, env={**os.environ, "MSYS_NO_PATHCONV": "1"})
        self.store = StateStore(d / "s.json")
        self.watcher = FakeWatcher(self.store)
        self.port = _free_port()
        ot = FakeOT({122943: _event(122943)}, {FID: _finding()})
        self.trig = st.SyslogTrigger(
            st.TriggerSettings(bind="127.0.0.1", ports=((self.port, "auto"),), allowed=("127.0.0.1",),
                               tls_cert=self.cert, tls_key=self.key, keepalive_minutes=0),
            self.watcher, ot_factory=lambda: ot, sleep=lambda s: None)
        self.stop = threading.Event()
        threading.Thread(target=self.trig.serve, args=(self.stop,), daemon=True).start()
        self.addCleanup(self.stop.set)
        deadline = time.time() + 5
        while time.time() < deadline:
            try:
                socket.create_connection(("127.0.0.1", self.port), timeout=1).close()
                break
            except OSError:
                time.sleep(0.1)

    def test_trusted_client_is_processed(self):
        ctx = ssl.create_default_context(cafile=self.cert)          # like Tenable OT with caCert
        with socket.create_connection(("127.0.0.1", self.port), timeout=5) as raw, \
                ctx.wrap_socket(raw, server_hostname="127.0.0.1") as tls:
            self.assertIn(tls.version(), ("TLSv1.2", "TLSv1.3"))
            tls.sendall((INTRUSION.format(id=122943) + " ").encode())
            deadline = time.time() + 6
            while time.time() < deadline and not self.watcher.decisions:
                time.sleep(0.1)
        self.assertEqual(self.watcher.decisions, [(FID, "auto", "syslog")])

    def test_client_with_other_ca_cannot_connect(self):
        ctx = ssl.create_default_context()                          # does not trust our certificate
        with socket.create_connection(("127.0.0.1", self.port), timeout=5) as raw:
            with self.assertRaises(ssl.SSLError):
                ctx.wrap_socket(raw, server_hostname="127.0.0.1")
        self.assertEqual(self.watcher.decisions, [])

    def test_plaintext_is_not_accepted(self):
        with socket.create_connection(("127.0.0.1", self.port), timeout=5) as raw:
            raw.sendall((INTRUSION.format(id=122943) + "\n").encode())
            time.sleep(1.5)
        self.assertEqual(self.watcher.decisions, [])

    def test_udp_is_off_with_tls(self):
        u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        u.sendto(KEEPALIVE.encode(), ("127.0.0.1", self.port))
        u.close()
        time.sleep(1)
        self.assertIsNone(self.trig.last_keepalive)

    def test_bad_certificate_path_is_explained(self):
        with self.assertRaises(RuntimeError) as cm:
            st.server_tls_context(st.TriggerSettings(tls_cert="/nonexistent.crt", tls_key="/x.key"))
        self.assertIn("Cannot load the syslog TLS certificate", str(cm.exception))


if __name__ == "__main__":
    unittest.main()
