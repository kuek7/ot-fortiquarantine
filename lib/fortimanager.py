"""FortiManager 7.x/8.x JSON-RPC API client."""
from __future__ import annotations
import logging
from typing import Any, Optional
from .http_client import post_json, HTTPError
# Re-exported so callers that do `from lib.fortimanager import FortiGateClient` keep working.
from .fortigate import FortiGateClient, FortiGateError  # noqa: F401

log = logging.getLogger(__name__)


class FortiManagerError(Exception):
    pass


class FortiManagerClient:
    def __init__(
        self,
        url: str,
        username: str,
        password: str,
        adom: str = "root",
        verify_tls: bool = False,
    ):
        self.base_url = url.rstrip("/")
        self.rpc_url = f"{self.base_url}/jsonrpc"
        self.adom = adom
        self.verify = verify_tls
        self._session: Optional[str] = None
        self._req_id = 0
        self._login(username, password)

    # ── Session ───────────────────────────────────────────────────────────────

    def _login(self, username: str, password: str) -> None:
        log.debug("Logging into FortiManager at %s…", self.base_url)
        self._req_id += 1
        payload = {
            "id": self._req_id,
            "method": "exec",
            "params": [{"url": "/sys/login/user", "data": {"user": username, "passwd": password}}],
        }
        try:
            body = post_json(self.rpc_url, payload)
        except HTTPError as exc:
            raise FortiManagerError(f"FortiManager login HTTP error: {exc}") from exc

        self._session = body.get("session")
        if not self._session:
            status = (body.get("result") or [{}])[0].get("status", {})
            raise FortiManagerError(
                f"FortiManager login failed: {status.get('message', 'no session returned')}"
            )
        log.debug("FortiManager session established.")

    def logout(self) -> None:
        if self._session:
            try:
                self._rpc("exec", "/sys/logout", {})
            except Exception:
                pass
            self._session = None

    # ── Core RPC ──────────────────────────────────────────────────────────────

    def _rpc(
        self,
        method: str,
        url_path: str,
        data: Any = None,
        authenticated: bool = True,
    ) -> dict:
        self._req_id += 1
        payload: dict = {
            "id": self._req_id,
            "method": method,
            "params": [{"url": url_path}],
            "verbose": 1,
        }
        if data is not None:
            payload["params"][0]["data"] = data
        if authenticated and self._session:
            payload["session"] = self._session

        try:
            body = post_json(self.rpc_url, payload)
        except HTTPError as exc:
            raise FortiManagerError(f"HTTP request failed: {exc}") from exc

        results = body.get("result", [])
        if results:
            status = results[0].get("status", {})
            code = status.get("code", 0)
            msg = status.get("message", "")
            if code not in (0, 300):  # 0=OK, 300=info/already-exists
                raise FortiManagerError(
                    f"FortiManager error {code}: {msg}\n"
                    f"URL: {url_path}"
                )
            return results[0].get("data") or results[0]

        return body

    # ── Address objects ───────────────────────────────────────────────────────

    def _obj_path(self, obj_path: str) -> str:
        if self.adom.lower() == "global":
            return f"/pm/config/global/obj/{obj_path}"
        return f"/pm/config/adom/{self.adom}/obj/{obj_path}"

    def get_address_group(self, name: str) -> Optional[dict]:
        """Return the address group dict or None if not found."""
        path = self._obj_path(f"firewall/addrgrp/{name}")
        try:
            return self._rpc("get", path)
        except FortiManagerError as exc:
            if "Object does not exist" in str(exc) or "No data available" in str(exc):
                return None
            raise

    def create_address_group(self, name: str, comment: str = "") -> dict:
        """Create an empty address group."""
        log.info("Creating address group %r in ADOM %r…", name, self.adom)
        path = self._obj_path("firewall/addrgrp")
        return self._rpc("add", path, {
            "name": name,
            "member": ["none"],  # FortiManager requires at least one member
            "comment": comment or "OT quarantine group — managed by ot-fortiquarantine",
        })

    def get_policy_packages(self) -> list[str]:
        """Return names of all policy packages in the ADOM."""
        try:
            pkgs = self._rpc("get", f"/pm/pkg/adom/{self.adom}")
            if isinstance(pkgs, list):
                return [p["name"] for p in pkgs if isinstance(p, dict) and p.get("name")]
        except FortiManagerError:
            pass
        return []

    def ensure_quarantine_policies(self, group_name: str, pkg_name: str = "") -> dict:
        """Create the two deny policies for the quarantine group if they don't exist."""
        if not pkg_name:
            pkgs = self.get_policy_packages()
            pkg_name = pkgs[0] if pkgs else "default"

        base = f"/pm/config/adom/{self.adom}/pkg/{pkg_name}/firewall/policy"
        created = {"outbound": False, "inbound": False, "pkg": pkg_name}

        outbound_name = f"{group_name}-Block"
        inbound_name = f"{group_name}-Inbound-Block"

        try:
            existing = self._rpc("get", base) or []
            existing_names = {p.get("name", "") for p in (existing if isinstance(existing, list) else [])}
        except FortiManagerError:
            existing_names = set()

        if outbound_name not in existing_names:
            self._rpc("add", base, {
                "name": outbound_name,
                "srcintf": ["any"], "dstintf": ["any"],
                "srcaddr": [group_name], "dstaddr": ["all"],
                "action": "deny", "schedule": ["always"],
                "service": ["ALL"], "logtraffic": "all", "status": "enable",
            })
            created["outbound"] = True

        if inbound_name not in existing_names:
            self._rpc("add", base, {
                "name": inbound_name,
                "srcintf": ["any"], "dstintf": ["any"],
                "srcaddr": ["all"], "dstaddr": [group_name],
                "action": "deny", "schedule": ["always"],
                "service": ["ALL"], "logtraffic": "all", "status": "enable",
            })
            created["inbound"] = True

        return created

    def ensure_address_object(self, ip: str, name: str = "") -> str:
        """Create a host address object in the ADOM if it doesn't exist; return its name."""
        obj_name = name or f"OT-Q-{ip.replace('.', '_')}"
        path = self._obj_path(f"firewall/address/{obj_name}")
        try:
            self._rpc("get", path)
            log.debug("Address object %r already exists.", obj_name)
        except FortiManagerError:
            log.info("Creating address object %r for %s…", obj_name, ip)
            create_path = self._obj_path("firewall/address")
            self._rpc("add", create_path, {
                "name": obj_name,
                "type": "ipmask",
                "subnet": f"{ip}/32",
                "comment": "OT quarantine — managed by ot-fortiquarantine",
            })
        return obj_name

    def add_to_quarantine_group(
        self,
        ip: str,
        group_name: str,
        asset_name: str = "",
    ) -> dict:
        """Add an IP to the quarantine address group via FortiManager.

        1. Ensure a /32 address object exists in the ADOM.
        2. Update the group in the ADOM.
        3. Write both to the FM per-device config database so the next
           install/device push carries them reliably.
        """
        obj_name = self.ensure_address_object(ip, f"OT-Q-{asset_name}" if asset_name else "")

        group = self.get_address_group(group_name)
        if group is None:
            log.info("Address group %r not found — creating automatically.", group_name)
            self.create_address_group(group_name)
            group = {"member": ["none"]}

        existing = [
            m if isinstance(m, str) else m.get("name", "")
            for m in (group.get("member") or [])
        ]
        real = [m for m in existing if m and m != "none"]
        if obj_name in real:
            log.warning("%r is already in group %r — no change needed.", obj_name, group_name)
            return {"status": "already_member", "object": obj_name, "group": group_name}

        new_members = real + [obj_name]
        path = self._obj_path(f"firewall/addrgrp/{group_name}")
        self._rpc("update", path, {"member": new_members})
        log.info("Added %r (%s) to group %r in ADOM.", obj_name, ip, group_name)

        # Write to FM per-device config database for immediate effect on next install
        device = self._get_device_name(hint_ip=ip)
        if device:
            try:
                self.ensure_address_on_device(device, obj_name, ip)
            except FortiManagerError as exc:
                log.warning("FM device-db address write failed: %s", exc)
            try:
                self.update_addrgrp_on_device(device, group_name, new_members)
                log.info("Wrote group %r to FM device-db for %r.", group_name, device)
            except FortiManagerError as exc:
                log.warning("FM device-db group write failed (will rely on next install): %s", exc)

        return {"status": "added", "object": obj_name, "group": group_name}

    # ── Policy install ────────────────────────────────────────────────────────

    # ── Device-level config (bypass FM install delta) ─────────────────────────

    def _dev_path(self, device: str, vdom: str, obj_path: str) -> str:
        return f"/pm/config/device/{device}/vdom/{vdom}/{obj_path}"

    def list_devices(self) -> list[dict]:
        """Return managed device list from ADOM."""
        try:
            result = self._rpc("get", f"/dvmdb/adom/{self.adom}/device")
            if isinstance(result, list):
                return result
        except FortiManagerError:
            pass
        return []

    def _get_device_name(self, hint_ip: str = "") -> str:
        """Return the target device name from the ADOM.

        Priority:
        1. FMG_DEVICE_NAME env var if set
        2. hint_ip exact match against device 'ip' field
        3. FGT_URL env var hostname/IP match
        4. First device in the ADOM (with warning if multiple)
        """
        import os, re
        explicit = (os.environ.get("FMG_DEVICE_NAME") or "").strip()
        if explicit:
            return explicit
        devices = self.list_devices()
        if not devices:
            return ""
        candidates = set()
        if hint_ip:
            candidates.add(hint_ip)
        fgt_url = (os.environ.get("FGT_URL") or "").strip()
        if fgt_url:
            m = re.search(r"[:/](\d+\.\d+\.\d+\.\d+)", fgt_url)
            if m:
                candidates.add(m.group(1))
            else:
                host = fgt_url.split("//")[-1].split("/")[0].split(":")[0]
                candidates.add(host)
        if candidates:
            for dev in devices:
                if isinstance(dev, dict):
                    dev_ip = str(dev.get("ip", dev.get("management_ip", ""))).strip()
                    for cand in candidates:
                        if cand and cand == dev_ip:  # exact match
                            return dev.get("name", "")
        if isinstance(devices[0], dict):
            name = devices[0].get("name", "")
            if len(devices) > 1:
                log.warning(
                    "_get_device_name: no IP match for candidates %s among %d devices — "
                    "falling back to first device %r. Set FMG_DEVICE_NAME to avoid this.",
                    candidates, len(devices), name,
                )
            return name
        return ""

    def ensure_address_on_device(self, device: str, obj_name: str, ip: str, vdom: str = "root") -> None:
        """Write a /32 host address directly to the device's config in FortiManager."""
        path = self._dev_path(device, vdom, f"firewall/address/{obj_name}")
        try:
            self._rpc("get", path)
            log.debug("Device address %r already in FM device-db.", obj_name)
            return
        except FortiManagerError as exc:
            if "Object does not exist" not in str(exc) and "No data" not in str(exc):
                raise
        log.info("Creating %r on device %r in FM device-db…", obj_name, device)
        create_path = self._dev_path(device, vdom, "firewall/address")
        self._rpc("add", create_path, {
            "name": obj_name,
            "type": "ipmask",
            "subnet": [ip, "255.255.255.255"],
            "comment": "OT quarantine — ot-fortiquarantine",
        })

    def update_addrgrp_on_device(self, device: str, group_name: str, members: list[str], vdom: str = "root") -> None:
        """Replace the member list of an address group in the device's FM config."""
        path = self._dev_path(device, vdom, f"firewall/addrgrp/{group_name}")
        self._rpc("update", path, {"member": members})
        log.info("Updated addrgrp %r on device %r in FM device-db: %s", group_name, device, members)

    def list_quarantine_members(self, group_name: str) -> list[str]:
        """Return current non-placeholder member names in the quarantine group."""
        group = self.get_address_group(group_name)
        if not group:
            return []
        existing = [
            m if isinstance(m, str) else m.get("name", "")
            for m in (group.get("member") or [])
        ]
        return [m for m in existing if m and m != "none"]

    def list_policy_packages(self) -> list[dict]:
        """List policy packages in the ADOM."""
        path = f"/pm/pkg/adom/{self.adom}"
        return self._rpc("get", path) or []

    def install_policy_package(self, pkg_name: str, target_devices: list[str] | None = None) -> dict:
        """Trigger a policy install for the ADOM's policy package."""
        log.info("Installing policy package %r…", pkg_name)
        data: dict = {
            "adom": self.adom,
            "pkg": pkg_name,
            "flags": ["none"],
        }
        if target_devices:
            data["scope"] = [{"name": d, "vdom": "root"} for d in target_devices]
        return self._rpc("exec", "/securityconsole/install/package", data)

    def install_device_and_wait(
        self,
        device_name: str = "",
        vdom: str = "root",
        timeout: int = 180,
        progress_cb=None,
    ) -> str:
        """Push full device config from FortiManager to the managed FortiGate."""
        import time
        # FortiManager returns task state as an integer: 0=pending, 1=running,
        # 2=canceling, 3=cancelled, 4=done, 5=error, 6=warning, 7=aborted
        _INT_STATE = {0: "pending", 1: "running", 2: "canceling", 3: "cancelled",
                      4: "done", 5: "error", 6: "warning", 7: "aborted"}
        if not device_name:
            device_name = self._get_device_name()
        if not device_name:
            log.warning("install_device_and_wait: no device found, skipping")
            return "done"
        log.info("Installing device config to %r…", device_name)
        result = self._rpc("exec", "/securityconsole/install/device", {
            "adom": self.adom,
            "scope": [{"name": device_name, "vdom": vdom}],
            "flags": ["none"],
        })
        task_id = result.get("task") if isinstance(result, dict) else None
        if not task_id:
            return "done"
        deadline = time.time() + timeout
        seen_max = 0
        last_task: dict = {}
        while time.time() < deadline:
            time.sleep(5)
            try:
                t = self._rpc("get", f"/task/task/{task_id}", {})
                if isinstance(t, dict):
                    last_task = t
                raw_state = t.get("state", "") if isinstance(t, dict) else ""
                if isinstance(raw_state, int):
                    state = _INT_STATE.get(raw_state, str(raw_state))
                else:
                    state = str(raw_state).lower()
                pct = t.get("percent", 0) if isinstance(t, dict) else 0
                seen_max = max(seen_max, pct)
                if progress_cb:
                    progress_cb(seen_max, state)
                if state in ("done", "error", "warning", "cancelled", "canceled", "aborted"):
                    if state == "error":
                        try:
                            detail = self._rpc("get", f"/task/task/{task_id}")
                            if isinstance(detail, dict):
                                last_task = detail
                        except FortiManagerError:
                            pass
                        if _task_install_ok(last_task):
                            return "verify_mismatch"
                    return state
            except FortiManagerError:
                pass
        return "timeout"

    def install_and_wait(
        self,
        pkg_name: str,
        target_devices: list[str] | None = None,
        timeout: int = 120,
        progress_cb=None,
    ) -> str:
        """Install a policy package and poll until done. Returns final state string."""
        import time
        _INT_STATE = {0: "pending", 1: "running", 2: "canceling", 3: "cancelled",
                      4: "done", 5: "error", 6: "warning", 7: "aborted"}
        result = self.install_policy_package(pkg_name, target_devices)
        task_id = result.get("task") if isinstance(result, dict) else None
        if not task_id:
            return "done"
        deadline = time.time() + timeout
        while time.time() < deadline:
            time.sleep(4)
            try:
                t = self._rpc("get", f"/task/task/{task_id}", {})
                raw_state = t.get("state", "") if isinstance(t, dict) else ""
                if isinstance(raw_state, int):
                    state = _INT_STATE.get(raw_state, str(raw_state))
                else:
                    state = str(raw_state).lower()
                pct = t.get("percent", 0) if isinstance(t, dict) else 0
                if progress_cb:
                    progress_cb(pct, state)
                if state in ("done", "error", "warning", "cancelled", "canceled", "aborted"):
                    return state
            except FortiManagerError:
                pass
        return "timeout"

    def remove_from_quarantine_group(
        self,
        ip: str,
        group_name: str,
    ) -> dict:
        """Remove all /32 address objects matching *ip* from the quarantine group."""
        group = self.get_address_group(group_name)
        if group is None:
            raise FortiManagerError(f"Address group {group_name!r} not found.")
        existing = [
            m if isinstance(m, str) else m.get("name", "")
            for m in (group.get("member") or [])
        ]
        to_remove: list[str] = []
        keep: list[str] = []
        for obj_name in existing:
            if not obj_name or obj_name == "none":
                continue
            try:
                addr = self._rpc("get", self._obj_path(f"firewall/address/{obj_name}"), {})
                subnet = addr.get("subnet", "") if isinstance(addr, dict) else ""
                if ip in str(subnet):
                    to_remove.append(obj_name)
                    continue
            except FortiManagerError:
                pass
            keep.append(obj_name)
        if not to_remove:
            return {"status": "not_member", "ip": ip, "group": group_name}

        adom_members = keep if keep else ["none"]
        path = self._obj_path(f"firewall/addrgrp/{group_name}")
        self._rpc("update", path, {"member": adom_members})
        log.info("Removed %s from group %r in ADOM.", to_remove, group_name)

        device = self._get_device_name(hint_ip=ip)
        if device:
            try:
                dev_members = keep if keep else ["none"]
                self.update_addrgrp_on_device(device, group_name, dev_members)
                log.info("Wrote group %r release to FM device-db for %r.", group_name, device)
            except FortiManagerError as exc:
                log.warning("FM device-db group write failed on release: %s", exc)
            # Delete the address objects from device-db so the diff install generates
            # "delete firewall address <obj>" commands. Without this, member=["none"] is
            # treated as a no-op by FortiManager's diff engine and nothing gets pushed.
            for obj_name in to_remove:
                try:
                    self._rpc("delete", self._dev_path(device, "root", f"firewall/address/{obj_name}"))
                    log.info("Deleted device-db address %r for %r.", obj_name, device)
                except FortiManagerError as exc:
                    log.warning("Could not delete device-db address %r: %s", obj_name, exc)

        return {"status": "removed", "objects": to_remove, "group": group_name}

    # ── Context manager ───────────────────────────────────────────────────────

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.logout()


def _task_install_ok(task: dict) -> bool:
    """True if task history contains 'install OK/verify FAIL' — push succeeded, only verify failed."""
    for line in (task.get("line") or []):
        if not isinstance(line, dict):
            continue
        for hist in (line.get("history") or []):
            if isinstance(hist, dict) and "install ok" in str(hist.get("detail", "")).lower():
                return True
    return False
