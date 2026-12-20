"""FortiManager 7.x/8.x JSON-RPC API client."""
from __future__ import annotations
import logging
from contextlib import contextmanager
from typing import Any, Optional
from .http_client import post_json, HTTPError
from .netutil import make_ssl_context, subnet_host_ip, address_object_name, object_comment, OBJ_PREFIX
# Re-exported so callers that do `from lib.fortimanager import FortiGateClient` keep working.
from .fortigate import FortiGateClient, FortiGateError  # noqa: F401

log = logging.getLogger(__name__)


class FortiManagerError(Exception):
    pass


def _is_not_found(exc: Exception) -> bool:
    msg = str(exc)
    return ("Object does not exist" in msg or "No data available" in msg
            or "error -3:" in msg or "error -3\n" in msg)


class FortiManagerClient:
    def __init__(
        self,
        url: str,
        username: str = "",
        password: str = "",
        adom: str = "root",
        verify_tls: bool = False,
        ca_file: str = "",
        api_key: str = "",
        vdom: str = "root",
    ):
        self.base_url = url.rstrip("/")
        self.rpc_url = f"{self.base_url}/jsonrpc"
        self.adom = adom
        self.vdom = vdom or "root"
        self.verify = verify_tls
        self._ctx = make_ssl_context(verify_tls, ca_file)
        self._session: Optional[str] = None
        self._api_key = api_key
        self._req_id = 0
        if api_key:
            # FortiManager 7.2.2+ API user: token in Authorization header, no session.
            log.debug("Using FortiManager API key authentication.")
        elif username and password:
            self._login(username, password)
        else:
            raise FortiManagerError("Set FMG_API_KEY, or FMG_USERNAME and FMG_PASSWORD.")

    def _headers(self) -> dict:
        return {"Authorization": f"Bearer {self._api_key}"} if self._api_key else {}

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
            body = post_json(self.rpc_url, payload, context=self._ctx)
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
            body = post_json(self.rpc_url, payload, headers=self._headers(), context=self._ctx)
        except HTTPError as exc:
            if exc.status == 401 and self._api_key:
                raise FortiManagerError(
                    "FortiManager rejected the API key (401). Check FMG_API_KEY, the API user's "
                    "trusted hosts and that JSON API access is set to Read-Write."
                ) from exc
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
            if _is_not_found(exc):
                return None
            raise

    def get_address(self, name: str) -> Optional[dict]:
        """Return an ADOM address object or None if it does not exist."""
        try:
            addr = self._rpc("get", self._obj_path(f"firewall/address/{name}"))
        except FortiManagerError as exc:
            if _is_not_found(exc):
                return None
            raise
        return addr if isinstance(addr, dict) else None

    @staticmethod
    def _member_names(group: Optional[dict]) -> list[str]:
        members = [
            m if isinstance(m, str) else (m.get("name", "") if isinstance(m, dict) else "")
            for m in ((group or {}).get("member") or [])
        ]
        return [m for m in members if m and m != "none"]

    def quarantine_members_with_ips(self, group_name: str) -> list[tuple[str, Optional[str]]]:
        """Return [(object_name, host_ip_or_None)] for every member of the quarantine group."""
        result = []
        for name in self._member_names(self.get_address_group(group_name)):
            try:
                addr = self.get_address(name)
            except FortiManagerError:
                addr = None
            result.append((name, subnet_host_ip(addr.get("subnet")) if addr else None))
        return result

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

    def ensure_address_object(self, ip: str, comment: str = "") -> str:
        """Create the /32 host object for *ip* in the ADOM if needed; return its name.

        The name is derived from the IP. If an object with that name exists but points
        somewhere else (manual edit), refuse rather than quarantine the wrong host.
        """
        obj_name = address_object_name(ip)
        existing = self.get_address(obj_name)
        if existing is not None:
            current = subnet_host_ip(existing.get("subnet"))
            if current != ip:
                raise FortiManagerError(
                    f"Address object {obj_name!r} exists but points to {existing.get('subnet')!r}, "
                    f"not {ip}/32. Fix or delete it in FortiManager, then retry."
                )
            log.debug("Address object %r already exists.", obj_name)
            return obj_name
        log.info("Creating address object %r for %s…", obj_name, ip)
        self._rpc("add", self._obj_path("firewall/address"), {
            "name": obj_name,
            "type": "ipmask",
            "subnet": f"{ip}/32",
            "comment": comment or object_comment(),
        })
        return obj_name

    def add_to_quarantine_group(
        self,
        ip: str,
        group_name: str,
        asset_name: str = "",
        finding_id: str = "",
    ) -> dict:
        """Add an IP to the quarantine address group via FortiManager.

        1. Ensure a /32 address object exists in the ADOM.
        2. Update the group in the ADOM.
        3. Write both to the FM per-device config database so the next
           install/device push carries them reliably.
        """
        group = self.get_address_group(group_name)
        if group is None:
            log.info("Address group %r not found — creating automatically.", group_name)
            self.create_address_group(group_name)
            group = {"member": ["none"]}
        real = self._member_names(group)

        # Already quarantined under any object name (incl. objects from older versions)?
        for name in real:
            try:
                addr = self.get_address(name)
            except FortiManagerError:
                continue
            if addr and subnet_host_ip(addr.get("subnet")) == ip:
                log.warning("%s already in group %r via %r — no change needed.", ip, group_name, name)
                return {"status": "already_member", "object": name, "group": group_name}

        obj_name = self.ensure_address_object(ip, object_comment(asset_name, finding_id))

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

    def ensure_address_on_device(self, device: str, obj_name: str, ip: str, vdom: str = "") -> None:
        """Write a /32 host address directly to the device's config in FortiManager."""
        vdom = vdom or self.vdom
        path = self._dev_path(device, vdom, f"firewall/address/{obj_name}")
        try:
            existing = self._rpc("get", path)
            current = subnet_host_ip(existing.get("subnet")) if isinstance(existing, dict) else None
            if current != ip:
                raise FortiManagerError(
                    f"Device-db address {obj_name!r} on {device!r} points to "
                    f"{existing.get('subnet') if isinstance(existing, dict) else '?'!r}, not {ip}/32."
                )
            log.debug("Device address %r already in FM device-db.", obj_name)
            return
        except FortiManagerError as exc:
            if not _is_not_found(exc):
                raise
        log.info("Creating %r on device %r in FM device-db…", obj_name, device)
        create_path = self._dev_path(device, vdom, "firewall/address")
        self._rpc("add", create_path, {
            "name": obj_name,
            "type": "ipmask",
            "subnet": [ip, "255.255.255.255"],
            "comment": "OT quarantine — ot-fortiquarantine",
        })

    def update_addrgrp_on_device(self, device: str, group_name: str, members: list[str], vdom: str = "") -> None:
        """Replace the member list of an address group in the device's FM config."""
        path = self._dev_path(device, vdom or self.vdom, f"firewall/addrgrp/{group_name}")
        self._rpc("update", path, {"member": members})
        log.info("Updated addrgrp %r on device %r in FM device-db: %s", group_name, device, members)

    def list_quarantine_members(self, group_name: str) -> list[str]:
        """Return current non-placeholder member names in the quarantine group."""
        return self._member_names(self.get_address_group(group_name))

    def install_device_and_wait(
        self,
        device_name: str = "",
        vdom: str = "",
        timeout: int = 180,
        progress_cb=None,
    ) -> str:
        """Push full device config from FortiManager to the managed FortiGate.

        Returns one of: done, warning, verify_mismatch, error, cancelled, aborted,
        timeout, no_device, no_task.
        """
        import time
        vdom = vdom or self.vdom
        if not device_name:
            device_name = self._get_device_name()
        if not device_name:
            log.warning("install_device_and_wait: no managed device found in ADOM %r", self.adom)
            return "no_device"
        log.info("Installing device config to %r…", device_name)
        result = self._rpc("exec", "/securityconsole/install/device", {
            "adom": self.adom,
            "scope": [{"name": device_name, "vdom": vdom}],
            "flags": ["none"],
        })
        task_id = result.get("task") if isinstance(result, dict) else None
        if not task_id:
            # Without a task we cannot confirm the push happened — never report success blindly.
            log.warning("install_device_and_wait: FortiManager returned no task id: %r", result)
            return "no_task"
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

    def remove_from_quarantine_group(
        self,
        ip: str,
        group_name: str,
    ) -> dict:
        """Remove the /32 address object(s) for exactly *ip* from the quarantine group."""
        group = self.get_address_group(group_name)
        if group is None:
            raise FortiManagerError(f"Address group {group_name!r} not found.")
        to_remove: list[str] = []
        keep: list[str] = []
        for obj_name in self._member_names(group):
            try:
                addr = self.get_address(obj_name)
            except FortiManagerError:
                addr = None
            # Exact host match only — releasing 10.0.0.1 must never release 10.0.0.10.
            if addr and subnet_host_ip(addr.get("subnet")) == ip:
                to_remove.append(obj_name)
            else:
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
                    self._rpc("delete", self._dev_path(device, self.vdom, f"firewall/address/{obj_name}"))
                    log.info("Deleted device-db address %r for %r.", obj_name, device)
                except FortiManagerError as exc:
                    log.warning("Could not delete device-db address %r: %s", obj_name, exc)

        # Clean up our own ADOM address objects so released hosts leave no leftovers.
        for obj_name in to_remove:
            if not obj_name.startswith(OBJ_PREFIX):
                continue
            try:
                self._rpc("delete", self._obj_path(f"firewall/address/{obj_name}"))
                log.info("Deleted ADOM address %r.", obj_name)
            except FortiManagerError as exc:
                log.warning("Could not delete ADOM address %r (still referenced?): %s", obj_name, exc)

        return {"status": "removed", "objects": to_remove, "group": group_name}

    # ── Workspace (ADOM locking) ──────────────────────────────────────────────

    def workspace_mode(self) -> str:
        """Return 'disabled', 'normal' (workspace) or 'workflow'; 'unknown' if it cannot be read."""
        try:
            data = self._rpc("get", "/cli/global/system/global", {"fields": ["workspace-mode"]})
        except FortiManagerError as exc:
            log.warning("Could not read FortiManager workspace mode: %s", exc)
            return "unknown"
        raw = data.get("workspace-mode") if isinstance(data, dict) else None
        if isinstance(raw, int):
            return {0: "disabled", 1: "normal", 2: "workflow"}.get(raw, "unknown")
        return str(raw).lower() if raw not in (None, "") else "unknown"

    def _ws_path(self, action: str) -> str:
        if self.adom.lower() == "global":
            return f"/dvmdb/global/workspace/{action}"
        return f"/dvmdb/adom/{self.adom}/workspace/{action}"

    def lock_holder(self) -> str:
        """Best-effort description of who currently holds the ADOM lock."""
        try:
            info = self._rpc("get", self._ws_path("lockinfo"))
        except FortiManagerError:
            return ""
        entries = info if isinstance(info, list) else [info] if isinstance(info, dict) else []
        holders = [str(e.get("lock_user") or e.get("user") or "") for e in entries if isinstance(e, dict)]
        return ", ".join(h for h in holders if h)

    def lock_adom(self) -> None:
        try:
            self._rpc("exec", self._ws_path("lock"))
        except FortiManagerError as exc:
            holder = self.lock_holder()
            who = f" (locked by {holder})" if holder else ""
            raise FortiManagerError(
                f"Could not lock ADOM '{self.adom}'{who}. Another administrator is probably editing it — "
                f"retry when they are done. Detail: {exc}"
            ) from exc
        log.info("Locked ADOM %r.", self.adom)

    def commit_adom(self) -> None:
        self._rpc("exec", self._ws_path("commit"))
        log.info("Committed ADOM %r.", self.adom)

    def unlock_adom(self) -> None:
        try:
            self._rpc("exec", self._ws_path("unlock"))
            log.info("Unlocked ADOM %r.", self.adom)
        except FortiManagerError as exc:
            log.warning("Could not unlock ADOM %r: %s", self.adom, exc)

    @contextmanager
    def workspace(self, setting: str = "auto"):
        """Lock the ADOM for the duration of a change when workspace mode requires it.

        setting: 'auto' (detect), 'on' (always lock), 'off' (never lock).
        Yields a handle whose commit() saves the changes early (e.g. before an install
        that runs while the lock is still held). On normal exit any uncommitted changes
        are committed; on error they are NOT committed and the lock is released, so
        FortiManager discards the half-done change. Workflow mode is not supported.
        """
        setting = (setting or "auto").lower()
        mode = "disabled" if setting == "off" else self.workspace_mode()
        if mode == "workflow" and setting != "on":
            raise FortiManagerError(
                "FortiManager is in workflow mode (changes need an approval session). "
                "ot-quarantine supports workspace mode but not workflow mode."
            )
        need_lock = setting == "on" or (setting == "auto" and mode == "normal")
        handle = _Workspace(self, need_lock)
        if need_lock:
            self.lock_adom()
        try:
            yield handle
            handle.commit()
        finally:
            if need_lock:
                self.unlock_adom()

    # ── Pending-change guard ──────────────────────────────────────────────────

    def device_pending_reason(self, device: str) -> Optional[str]:
        """Why installing to *device* would push more than our change, or None if it is clean.

        Checks the device database status (other admins' unsaved device changes) and the
        config status (device changed locally, an install would overwrite it).
        Returns 'unknown: …' when FortiManager does not report the status.
        """
        try:
            dev = self._rpc("get", f"/dvmdb/adom/{self.adom}/device/{device}",
                            {"fields": ["name", "db_status", "conf_status"]})
        except FortiManagerError as exc:
            return f"unknown: could not read device status ({exc})"
        if not isinstance(dev, dict):
            return "unknown: device status not returned"
        db = dev.get("db_status")
        conf = dev.get("conf_status")
        db = {0: "unknown", 1: "nomod", 2: "mod"}.get(db, db) if isinstance(db, int) else str(db or "").lower()
        conf = {0: "unknown", 1: "insync", 2: "outofsync"}.get(conf, conf) if isinstance(conf, int) else str(conf or "").lower()
        reasons = []
        if db == "mod":
            reasons.append("FortiManager already holds other uninstalled changes for this device")
        if conf == "outofsync":
            reasons.append("the FortiGate was changed locally and is out of sync with FortiManager")
        if reasons:
            return "; ".join(reasons)
        if db in ("", "unknown") and conf in ("", "unknown"):
            return "unknown: FortiManager did not report the device's sync status"
        return None

    # ── Empty-package guard ───────────────────────────────────────────────────

    def device_package(self, device: str) -> Optional[str]:
        """Path of the policy package assigned to *device* (e.g. 'default' or 'Site/pkg'), or None.

        Raises FortiManagerError when the package list cannot be read.
        """
        pkgs = self._rpc("get", f"/pm/pkg/adom/{self.adom}")

        def walk(items, prefix=""):
            for p in items if isinstance(items, list) else []:
                if not isinstance(p, dict) or not p.get("name"):
                    continue
                path = f"{prefix}{p['name']}"
                if str(p.get("type", "pkg")).lower() == "folder":
                    found = walk(p.get("subobj"), path + "/")
                    if found:
                        return found
                    continue
                for m in p.get("scope member") or []:
                    if isinstance(m, dict) and m.get("name") == device:
                        return path
            return None

        return walk(pkgs)

    def empty_package_reason(self, device: str, group_name: str) -> Optional[str]:
        """Why installing to *device* could wipe its firewall rules, or None if the package looks sane.

        After a FortiManager reset the device's policy package can be empty (or hold only the
        quarantine deny rules recreated by --setup-fm). An install would then delete every
        rule on the FortiGate. Returns 'unknown: …' when FortiManager does not tell us.
        """
        try:
            pkg = self.device_package(device)
        except FortiManagerError as exc:
            return f"unknown: could not read policy packages ({exc})"
        if not pkg:
            return None     # no package assigned: an install does not touch the firewall policies
        try:
            policies = self._rpc("get", f"/pm/config/adom/{self.adom}/pkg/{pkg}/firewall/policy",
                                 {"fields": ["name", "policyid"]})
        except FortiManagerError as exc:
            if _is_not_found(exc):
                policies = []
            else:
                return f"unknown: could not read policies of package {pkg!r} ({exc})"
        if isinstance(policies, dict):
            policies = [policies]
        ours = {f"{group_name}-Block", f"{group_name}-Inbound-Block"}
        others = [p for p in (policies or []) if isinstance(p, dict) and p.get("name") not in ours]
        if others:
            return None
        what = "no firewall policies" if not policies else "only the quarantine deny policies"
        return (f"policy package {pkg!r} for {device!r} contains {what} — FortiManager was probably "
                f"reset. Installing it would remove all other rules from the FortiGate")

    # ── Context manager ───────────────────────────────────────────────────────

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.logout()


class _Workspace:
    """Handle yielded by FortiManagerClient.workspace()."""

    def __init__(self, fmg: "FortiManagerClient", locked: bool):
        self.fmg = fmg
        self.locked = locked
        self.committed = False

    def commit(self) -> None:
        if self.locked and not self.committed:
            self.fmg.commit_adom()
            self.committed = True


# FortiManager task states as integers.
_INT_STATE = {0: "pending", 1: "running", 2: "canceling", 3: "cancelled",
              4: "done", 5: "error", 6: "warning", 7: "aborted"}


def _task_install_ok(task: dict) -> bool:
    """True if task history contains 'install OK/verify FAIL' — push succeeded, only verify failed."""
    for line in (task.get("line") or []):
        if not isinstance(line, dict):
            continue
        for hist in (line.get("history") or []):
            if isinstance(hist, dict) and "install ok" in str(hist.get("detail", "")).lower():
                return True
    return False
