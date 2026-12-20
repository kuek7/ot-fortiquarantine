"""Least-privilege API user provisioning (FortiManager / FortiGate), against fakes."""
import unittest

from lib import provision
from lib.fortigate import FortiGateError
from lib.fortimanager import FortiManagerError


class FakeFMG:
    def __init__(self, version="v7.4.3-build2487", mode="disabled", extra_profile=None,
                 password_required=False, existing=()):
        self.adom = "OT"
        self.version, self.mode = version, mode
        # existing: paths, or (path, object) pairs
        self.objects = {e[0]: dict(e[1]) for e in existing if isinstance(e, tuple)}
        self.objects.update({e: {} for e in existing if isinstance(e, str)})
        self.extra = dict(extra_profile or {})
        self.password_required = password_required
        self.calls = []

    def workspace_mode(self):
        return self.mode

    def _rpc(self, method, url, data=None):
        self.calls.append((method, url, data))
        if url == "/sys/status":
            return {"Version": self.version}
        if method == "get":
            if url not in self.objects:
                raise FortiManagerError(f"FortiManager error -3: Object does not exist\nURL: {url}")
            return dict(self.objects[url])
        if method == "add":
            if self.password_required and url.endswith("/user") and "password" not in data:
                raise FortiManagerError("FortiManager error -10: password is required")
            key = url + "/" + (data["userid"] if url.endswith("/user") else data["profileid"])
            self.objects[key] = {**(self.extra if "profile" in url else {}), **data}
            return {}
        if method == "update":
            self.objects.setdefault(url, {}).update(data)
            return {}
        raise AssertionError((method, url))


class FMGProvisionTests(unittest.TestCase):
    PROFILE = "/cli/global/system/admin/profile/ot-quarantine"
    USER = "/cli/global/system/admin/user/ot-quarantine-api"

    def test_creates_profile_and_user(self):
        fmg = FakeFMG(extra_profile={"system-setting": "read-write", "log-viewer": "read"})
        res = provision.provision_fmg(fmg, "10.0.0.50")
        prof = fmg.objects[self.PROFILE]
        for k, v in provision.FMG_RIGHTS.items():
            self.assertEqual(prof[k], v)
        self.assertEqual(prof["system-setting"], "none")      # extra rights are switched off
        self.assertEqual(prof["log-viewer"], "none")
        user = fmg.objects[self.USER]
        self.assertEqual(user["user_type"], "api")
        self.assertEqual(user["trusthost1"], "10.0.0.50 255.255.255.255")
        self.assertEqual(user["adom"], [{"adom-name": "OT"}])
        self.assertEqual(res.workspace, "off")
        self.assertEqual(res.warnings, [])
        self.assertIn("execute api-user generate-key ot-quarantine-api", res.manual_key_steps[0])

    # FortiManager returns trusted hosts as [ip, mask]; unused slots are 255.255.255.255 pairs
    @staticmethod
    def _user_for(ip):
        return {"userid": "ot-quarantine-api", "user_type": "api",
                "trusthost1": [ip, "255.255.255.255"],
                "trusthost2": ["255.255.255.255", "255.255.255.255"]}

    def test_existing_objects_of_this_host_are_updated(self):
        fmg = FakeFMG(existing=(self.PROFILE, (self.USER, self._user_for("10.0.0.50"))), mode="normal")
        res = provision.provision_fmg(fmg, "10.0.0.50")
        methods = [(m, u) for m, u, _ in fmg.calls if m in ("add", "update")]
        self.assertNotIn("add", [m for m, _ in methods])
        self.assertEqual(res.user, "ot-quarantine-api")
        self.assertEqual(res.workspace, "on")

    def test_user_of_another_host_is_left_alone(self):
        fmg = FakeFMG(existing=(self.PROFILE, (self.USER, self._user_for("10.0.0.70"))))
        res = provision.provision_fmg(fmg, "10.0.0.52")
        self.assertEqual(fmg.objects[self.USER]["trusthost1"], ["10.0.0.70", "255.255.255.255"])
        self.assertNotIn(("update", self.USER), [(m, u) for m, u, _ in fmg.calls])
        self.assertEqual(res.user, "ot-quarantine-api-10-0-0-52")
        new = fmg.objects[self.USER + "-10-0-0-52"]
        self.assertEqual(new["trusthost1"], "10.0.0.52 255.255.255.255")
        self.assertIn("generate-key ot-quarantine-api-10-0-0-52", res.manual_key_steps[0])
        self.assertIn("OTQ_USER=ot-quarantine-api-10-0-0-52", res.as_lines())
        self.assertTrue(any("10.0.0.70" in w and "left untouched" in w for w in res.warnings))

    def test_user_open_to_any_host_is_left_alone(self):
        fmg = FakeFMG(existing=((self.USER, {"trusthost1": ["0.0.0.0", "0.0.0.0"]}),))
        res = provision.provision_fmg(fmg, "10.0.0.52")
        self.assertEqual(res.user, "ot-quarantine-api-10-0-0-52")

    def test_per_host_user_is_reused_on_rerun(self):
        fmg = FakeFMG(existing=((self.USER, self._user_for("10.0.0.70")),))
        provision.provision_fmg(fmg, "10.0.0.52")
        res = provision.provision_fmg(fmg, "10.0.0.52")
        self.assertEqual(res.user, "ot-quarantine-api-10-0-0-52")
        self.assertEqual([w for w in res.warnings if "left untouched" in w].__len__(), 1)

    def test_explicit_name_in_use_elsewhere_is_refused(self):
        other = (self.USER.replace("ot-quarantine-api", "custom"), self._user_for("10.0.0.70"))
        fmg = FakeFMG(existing=(other,))
        with self.assertRaises(provision.ProvisionError) as cm:
            provision.provision_fmg(fmg, "10.0.0.52", user="custom")
        self.assertIn("10.0.0.70", str(cm.exception))
        self.assertEqual(fmg.objects[other[0]]["trusthost1"], ["10.0.0.70", "255.255.255.255"])

    def test_old_version_refused(self):
        with self.assertRaises(provision.ProvisionError):
            provision.provision_fmg(FakeFMG(version="v7.0.12-build0546"), "10.0.0.50")

    def test_random_password_when_required(self):
        fmg = FakeFMG(password_required=True)
        provision.provision_fmg(fmg, "10.0.0.50")
        self.assertGreater(len(fmg.objects[self.USER]["password"]), 20)

    def test_workflow_mode_warns(self):
        res = provision.provision_fmg(FakeFMG(mode="workflow"), "10.0.0.50")
        self.assertTrue(any("workflow" in w for w in res.warnings))

    def test_output_lines_parse(self):
        lines = provision.provision_fmg(FakeFMG(), "10.0.0.50").as_lines()
        self.assertIn("OTQ_TRUSTED_HOST=10.0.0.50", lines)
        self.assertIn("OTQ_RIGHT=policy-objects:read-write", lines)
        self.assertTrue(all(line.startswith("OTQ_") and "\n" not in line for line in lines))


class FakeFGT:
    def __init__(self, token="tok123", grant_address=True):
        self.store, self.token, self.grant_address = {}, token, grant_address
        self.calls = []

    @staticmethod
    def _q(name):
        return name

    def _req(self, method, path, data=None, api="cmdb"):
        self.calls.append((method, path, api))
        if api == "monitor":
            return {"results": {"access_token": self.token}} if self.token else {"results": {}}
        if method == "GET":
            if path not in self.store:
                raise FortiGateError("not found", 404)
            return {"results": [self.store[path]]}
        if method == "POST":
            body = dict(data)
            if path == "system/accprofile" and not self.grant_address:
                body["fwgrp-permission"] = {**body["fwgrp-permission"], "address": "read"}
            self.store[f"{path}/{data['name']}"] = body
            return {}
        if method == "PUT":
            self.store[path].update(data)
            return {}
        raise AssertionError((method, path))


class FGTProvisionTests(unittest.TestCase):
    def test_creates_profile_user_and_token(self):
        fgt = FakeFGT()
        res = provision.provision_fgt(fgt, "10.0.0.50", vdom="root")
        prof = fgt.store["system/accprofile/ot-quarantine"]
        self.assertEqual(prof["fwgrp"], "custom")
        self.assertEqual(prof["fwgrp-permission"]["address"], "read-write")
        self.assertEqual(prof["fwgrp-permission"]["policy"], "none")
        self.assertEqual(prof["sysgrp"], "none")
        user = fgt.store["system/api-user/ot-quarantine-api"]
        self.assertEqual(user["trusthost"][0]["ipv4-trusthost"], "10.0.0.50 255.255.255.255")
        self.assertEqual(res.api_key, "tok123")
        self.assertEqual(res.warnings, [])
        self.assertIn(("POST", "system/api-user/generate-key", "monitor"), fgt.calls)

    def test_rerun_on_same_host_updates_instead_of_creating(self):
        fgt = FakeFGT()
        provision.provision_fgt(fgt, "10.0.0.50")
        res = provision.provision_fgt(fgt, "10.0.0.50")
        self.assertEqual(res.user, "ot-quarantine-api")
        self.assertEqual([c for c in fgt.calls if c[0] == "POST" and c[2] == "cmdb"].__len__(), 2)
        self.assertIn(("PUT", "system/api-user/ot-quarantine-api", "cmdb"), fgt.calls)

    def test_second_host_gets_its_own_user(self):
        fgt = FakeFGT()
        provision.provision_fgt(fgt, "10.0.0.50")
        res = provision.provision_fgt(fgt, "10.0.0.51")
        self.assertEqual(fgt.store["system/api-user/ot-quarantine-api"]["trusthost"][0]["ipv4-trusthost"],
                         "10.0.0.50 255.255.255.255")          # first server keeps working
        self.assertEqual(res.user, "ot-quarantine-api-10-0-0-51")
        self.assertEqual(fgt.store["system/api-user/ot-quarantine-api-10-0-0-51"]["trusthost"][0]
                         ["ipv4-trusthost"], "10.0.0.51 255.255.255.255")
        self.assertNotIn(("PUT", "system/api-user/ot-quarantine-api", "cmdb"), fgt.calls)

    def test_missing_token_is_an_error(self):
        with self.assertRaises(provision.ProvisionError):
            provision.provision_fgt(FakeFGT(token=""), "10.0.0.50")

    def test_insufficient_rights_warn(self):
        res = provision.provision_fgt(FakeFGT(grant_address=False), "10.0.0.50")
        self.assertTrue(any("address read-write" in w for w in res.warnings))


class HelperTests(unittest.TestCase):
    def test_parse_version(self):
        self.assertEqual(provision.parse_version("v7.2.2-build1334 230201"), (7, 2, 2))
        self.assertIsNone(provision.parse_version(""))

    def test_local_ip_towards_loopback(self):
        self.assertEqual(provision.local_ip_towards("https://127.0.0.1"), "127.0.0.1")


if __name__ == "__main__":
    unittest.main()
