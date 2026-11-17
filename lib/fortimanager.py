"""FortiManager 7.x/8.x JSON-RPC API client + FortiGate direct REST client."""
from __future__ import annotations
import json
import logging
import urllib.request
import ssl
from typing import Any, Optional
from .http_client import post_json, HTTPError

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
        # Login returns session at the top level of the JSON body — bypass _rpc result-unwrap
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

    # ── Core RPC ─────────────────────────────────────────────────────────────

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

        # FortiManager returns result codes inside the response body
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
        """Create the two deny policies for the quarantine group if they don't already exist.

        Returns a dict with keys 'outbound' and 'inbound', each True if created.
        """
        if not pkg_name:
            pkgs = self.get_policy_packages()
            pkg_name = pkgs[0] if pkgs else "default"

        base = f"/pm/config/adom/{self.adom}/pkg/{pkg_name}/firewall/policy"
        created = {"outbound": False, "inbound": False, "pkg": pkg_name}

        outbound_name = f"{group_name}-Block"
        inbound_name = f"{group_name}-Inbound-Block"

        # Check existing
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
        """Create a host address object if it doesn't exist; return its name."""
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
        fgt: "Optional[FortiGateClient]" = None,
    ) -> dict:
        """Add an IP to the quarantine address group.

        1. Ensure a /32 address object exists in FortiManager ADOM and on the device.
        2. Update the group in FortiManager ADOM and on the device.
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
        # strip placeholder
        real = [m for m in existing if m and m != "none"]
        if obj_name in real:
            log.warning("%r is already in group %r — no change needed.", obj_name, group_name)
            return {"status": "already_member", "object": obj_name, "group": group_name}

        new_members = real + [obj_name]
        # Update FortiManager ADOM
        path = self._obj_path(f"firewall/addrgrp/{group_name}")
        self._rpc("update", path, {"member": new_members})
        log.info("Added %r (%s) to group %r in ADOM.", obj_name, ip, group_name)

        # Push directly to device (FortiManager install doesn't reliably sync address objects)
        if fgt is not None:
            fgt.ensure_address(obj_name, ip)
            fgt.set_addrgrp_members(group_name, new_members)
            log.info("Pushed %r + group %r directly to FortiGate.", obj_name, group_name)
        else:
            # Fall back: write to FM's per-device config database so the next install
            # pushes the address object reliably (no delta-sync skip).
            device = self._get_device_name(hint_ip=ip)
            if device:
                try:
                    self.ensure_address_on_device(device, obj_name, ip)
                    self.update_addrgrp_on_device(device, group_name, new_members)
                    log.info("Wrote %r + group %r to FM device-db for %r.", obj_name, group_name, device)
                except FortiManagerError as exc:
                    log.warning("FM device-db write failed (will rely on next install): %s", exc)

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
        2. hint_ip match against device 'ip' field
        3. FGT_URL env var hostname/IP match
        4. First device in the ADOM
        """
        import os, re
        explicit = (os.environ.get("FMG_DEVICE_NAME") or "").strip()
        if explicit:
            return explicit
        devices = self.list_devices()
        if not devices:
            return ""
        # Build IP search candidates
        candidates = set()
        if hint_ip:
            candidates.add(hint_ip)
        fgt_url = (os.environ.get("FGT_URL") or "").strip()
        if fgt_url:
            m = re.search(r"[:/](\d+\.\d+\.\d+\.\d+)", fgt_url)
            if m:
                candidates.add(m.group(1))
            else:
                # hostname form — try last segment
                host = fgt_url.split("//")[-1].split("/")[0].split(":")[0]
                candidates.add(host)
        if candidates:
            for dev in devices:
                if isinstance(dev, dict):
                    dev_ip = str(dev.get("ip", dev.get("management_ip", ""))).strip()
                    for cand in candidates:
                        if cand and cand == dev_ip:  # exact match — "10.0.0.1" must not match "10.0.0.201"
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
        """Directly create a /32 host address in the device's config in FortiManager.

        This writes to the per-device config database in FortiManager, bypassing
        the ADOM-level delta-sync that skips new address objects during install.
        """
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
        """Trigger a policy install for the ADOM's policy package.

        target_devices: list of device names; if empty, installs to all scope members.
        Returns the raw RPC result (contains task ID).
        """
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
        """Push full device config from FortiManager to the managed FortiGate.

        Uses securityconsole/install/device which reliably pushes ALL objects
        including address objects with their attributes (unlike install/package
        which only does a delta-sync and skips new address object attribute updates).
        """
        import time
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
                state = t.get("state", "") if isinstance(t, dict) else ""
                pct   = t.get("percent", 0) if isinstance(t, dict) else 0
                seen_max = max(seen_max, pct)
                if progress_cb:
                    progress_cb(seen_max, state)
                if state in ("done", "error", "warning", "cancelled", "aborted"):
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
        result = self.install_policy_package(pkg_name, target_devices)
        task_id = result.get("task") if isinstance(result, dict) else None
        if not task_id:
            return "done"
        deadline = time.time() + timeout
        while time.time() < deadline:
            time.sleep(4)
            try:
                t = self._rpc("get", f"/task/task/{task_id}", {})
                state = t.get("state", "") if isinstance(t, dict) else ""
                pct   = t.get("percent", 0) if isinstance(t, dict) else 0
                if progress_cb:
                    progress_cb(pct, state)
                if state in ("done", "error", "warning", "cancelled", "aborted"):
                    return state
            except FortiManagerError:
                pass
        return "timeout"

    def remove_from_quarantine_group(
        self,
        ip: str,
        group_name: str,
        fgt: "Optional[FortiGateClient]" = None,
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
        # Update ADOM
        adom_members = keep if keep else ["none"]
        path = self._obj_path(f"firewall/addrgrp/{group_name}")
        self._rpc("update", path, {"member": adom_members})
        log.info("Removed %s from group %r in ADOM.", to_remove, group_name)
        # Push directly to device
        if fgt is not None:
            device_keep = keep if keep else []
            if device_keep:
                fgt.set_addrgrp_members(group_name, device_keep)
            else:
                fgt.set_addrgrp_members(group_name, ["none"])
            log.info("Pushed group %r release directly to FortiGate.", group_name)
        else:
            device = self._get_device_name(hint_ip=ip)
            if device:
                try:
                    dev_members = keep if keep else ["none"]
                    self.update_addrgrp_on_device(device, group_name, dev_members)
                    log.info("Wrote group %r release to FM device-db for %r.", group_name, device)
                except FortiManagerError as exc:
                    log.warning("FM device-db write failed on release: %s", exc)
        return {"status": "removed", "objects": to_remove, "group": group_name}

    # ── Context manager ───────────────────────────────────────────────────────

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.logout()


# ── FortiGate direct REST client ──────────────────────────────────────────────
# Used to push address objects directly to the device, bypassing FortiManager's
# delta-sync which does not reliably push new address objects after a policy install.

class FortiGateError(Exception):
    pass


def _task_install_ok(task: dict) -> bool:
    """True if task history contains 'install OK/verify FAIL' — push succeeded, only verify failed."""
    for line in (task.get("line") or []):
        if not isinstance(line, dict):
            continue
        for hist in (line.get("history") or []):
            if isinstance(hist, dict) and "install ok" in str(hist.get("detail", "")).lower():
                return True
    return False


class FortiGateClient:
    """Thin REST client for the FortiGate device API (v2)."""

    def __init__(self, url: str, username: str, password: str):
        self.base = url.rstrip("/")
        self._ctx = ssl.create_default_context()
        self._ctx.check_hostname = False
        self._ctx.verify_mode = ssl.CERT_NONE
        self._csrf: Optional[str] = None
        self._cookies: dict = {}
        self._login(username, password)

    def _login(self, username: str, password: str) -> None:
        import http.cookiejar
        self._jar = http.cookiejar.CookieJar()
        opener = urllib.request.build_opener(
            urllib.request.HTTPSHandler(context=self._ctx),
            urllib.request.HTTPCookieProcessor(self._jar),
        )
        payload = json.dumps({"username": username, "secretkey": password, "ajax": 1}).encode()
        req = urllib.request.Request(
            f"{self.base}/api/v2/authentication",
            data=payload,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with opener.open(req, timeout=15) as resp:
            body = json.loads(resp.read())
        # Check login status in response body before looking for tokens
        status = body.get("status", 0)
        if status != 0:
            err_msg = body.get("error_message") or body.get("status_message") or f"status={status}"
            raise FortiGateError(f"FortiGate login failed: {err_msg}")
        # Extract CSRF token from cookies (name format: ccsrf_token_443_<hash>)
        for cookie in self._jar:
            if "csrf" in cookie.name.lower() and cookie.value:
                self._csrf = cookie.value.strip('"')
                break
        if not self._csrf:
            raise FortiGateError("FortiGate login failed — no CSRF token in response cookies")
        self._opener = opener
        log.debug("FortiGate session established, csrf=%s", self._csrf[:8] + "…")

    def _headers(self) -> dict:
        h: dict = {"Content-Type": "application/json"}
        if self._csrf:
            h["X-CSRFTOKEN"] = self._csrf
        return h

    def _req(self, method: str, path: str, data: Any = None) -> Any:
        url = f"{self.base}/api/v2/cmdb/{path}"
        payload = json.dumps(data).encode() if data is not None else None
        req = urllib.request.Request(url, data=payload, headers=self._headers(), method=method)
        try:
            with self._opener.open(req, timeout=15) as resp:
                body = json.loads(resp.read())
                return body
        except urllib.error.HTTPError as exc:
            body_text = exc.read().decode(errors="replace")
            raise FortiGateError(f"FortiGate {method} {path} → {exc.code}: {body_text}") from exc

    def ensure_address(self, name: str, ip: str) -> None:
        """Create a /32 host address object on the device if it doesn't exist."""
        try:
            self._req("GET", f"firewall/address/{name}")
            log.debug("FortiGate address %r already exists.", name)
            return
        except FortiGateError as exc:
            if "404" not in str(exc) and "Entry Not Found" not in str(exc):
                raise
        log.info("Creating FortiGate address object %r = %s", name, ip)
        self._req("POST", "firewall/address", {
            "name": name,
            "type": "ipmask",
            "subnet": f"{ip}/32",
            "comment": "OT quarantine — ot-fortiquarantine",
        })

    def set_addrgrp_members(self, group_name: str, members: list[str]) -> None:
        """Replace the member list of an address group on the device."""
        payload = {"member": [{"name": m} for m in members]}
        try:
            self._req("PUT", f"firewall/addrgrp/{group_name}", payload)
            log.info("FortiGate addrgrp %r members updated: %s", group_name, members)
        except FortiGateError as exc:
            if "404" not in str(exc):
                raise
            # Group doesn't exist on device — create it
            payload["name"] = group_name
            self._req("POST", "firewall/addrgrp", payload)
            log.info("FortiGate addrgrp %r created with members: %s", group_name, members)
