"""FortiGate 7.x/8.x direct REST API client (device-only, no FortiManager)."""
from __future__ import annotations
import json
import logging
import ssl
import urllib.request
from typing import Any, Optional

log = logging.getLogger(__name__)


class FortiGateError(Exception):
    pass


class FortiGateClient:
    """REST client for the FortiGate device API (v2)."""

    def __init__(self, url: str, username: str, password: str):
        self.base = url.rstrip("/")
        self._ctx = ssl.create_default_context()
        self._ctx.check_hostname = False
        self._ctx.verify_mode = ssl.CERT_NONE
        self._csrf: Optional[str] = None
        self._login(username, password)

    def _login(self, username: str, password: str) -> None:
        import http.cookiejar
        self._jar = http.cookiejar.CookieJar()
        self._opener = urllib.request.build_opener(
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
        with self._opener.open(req, timeout=15) as resp:
            body = json.loads(resp.read())
        if body.get("status", 0) != 0:
            err = body.get("error_message") or body.get("status_message") or f"status={body.get('status')}"
            raise FortiGateError(f"FortiGate login failed: {err}")
        for cookie in self._jar:
            if "csrf" in cookie.name.lower() and cookie.value:
                self._csrf = cookie.value.strip('"')
                break
        if not self._csrf:
            raise FortiGateError("FortiGate login failed — no CSRF token in response cookies")
        log.debug("FortiGate session established, csrf=%s…", self._csrf[:8])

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
                return json.loads(resp.read())
        except urllib.error.HTTPError as exc:
            body_text = exc.read().decode(errors="replace")
            raise FortiGateError(f"FortiGate {method} {path} → {exc.code}: {body_text}") from exc

    # ── Address objects ───────────────────────────────────────────────────────

    def ensure_address(self, name: str, ip: str) -> None:
        """Create a /32 host address object if it doesn't exist."""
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

    # ── Address groups ────────────────────────────────────────────────────────

    def get_addrgrp(self, group_name: str) -> Optional[dict]:
        """Return address group dict or None if not found."""
        try:
            body = self._req("GET", f"firewall/addrgrp/{group_name}")
            results = body.get("results", []) if isinstance(body, dict) else []
            return results[0] if results else None
        except FortiGateError as exc:
            if "404" in str(exc) or "Entry Not Found" in str(exc):
                return None
            raise

    def ensure_addrgrp(self, group_name: str, comment: str = "") -> None:
        """Create the address group if it does not exist."""
        if self.get_addrgrp(group_name) is not None:
            log.debug("FortiGate addrgrp %r already exists.", group_name)
            return
        log.info("Creating FortiGate address group %r…", group_name)
        self._req("POST", "firewall/addrgrp", {
            "name": group_name,
            "member": [{"name": "none"}],
            "comment": comment or "OT quarantine group — managed by ot-fortiquarantine",
        })

    def set_addrgrp_members(self, group_name: str, members: list[str]) -> None:
        """Replace the member list of an address group on the device."""
        payload = {"member": [{"name": m} for m in members]}
        try:
            self._req("PUT", f"firewall/addrgrp/{group_name}", payload)
            log.info("FortiGate addrgrp %r updated: %s", group_name, members)
        except FortiGateError as exc:
            if "404" not in str(exc):
                raise
            # Group doesn't exist on device — create it
            payload["name"] = group_name
            self._req("POST", "firewall/addrgrp", payload)
            log.info("FortiGate addrgrp %r created with members: %s", group_name, members)

    def add_to_addrgrp(self, ip: str, group_name: str, asset_name: str = "") -> dict:
        """Create /32 address object and add it to the quarantine group."""
        obj_name = (
            f"OT-Q-{asset_name.replace(' ', '_')[:28]}"
            if asset_name
            else f"OT-Q-{ip.replace('.', '_')}"
        )
        self.ensure_address(obj_name, ip)
        self.ensure_addrgrp(group_name)

        grp = self.get_addrgrp(group_name)
        existing = [m.get("name", "") for m in (grp.get("member") or []) if isinstance(m, dict)]
        real = [m for m in existing if m and m != "none"]
        if obj_name in real:
            log.warning("%r is already in FortiGate group %r.", obj_name, group_name)
            return {"status": "already_member", "object": obj_name, "group": group_name}

        self.set_addrgrp_members(group_name, real + [obj_name])
        log.info("Added %r (%s) to FortiGate group %r.", obj_name, ip, group_name)
        return {"status": "added", "object": obj_name, "group": group_name}

    def remove_from_addrgrp(self, ip: str, group_name: str) -> dict:
        """Remove all /32 address objects matching *ip* from the group."""
        grp = self.get_addrgrp(group_name)
        if grp is None:
            raise FortiGateError(f"Address group {group_name!r} not found.")
        existing = [m.get("name", "") for m in (grp.get("member") or []) if isinstance(m, dict)]
        to_remove: list[str] = []
        keep: list[str] = []
        for obj_name in existing:
            if not obj_name or obj_name == "none":
                continue
            try:
                body = self._req("GET", f"firewall/address/{obj_name}")
                results = body.get("results", []) if isinstance(body, dict) else []
                addr = results[0] if results else {}
                subnet = str(addr.get("subnet", ""))
                if ip in subnet:
                    to_remove.append(obj_name)
                    continue
            except FortiGateError:
                pass
            keep.append(obj_name)
        if not to_remove:
            return {"status": "not_member", "ip": ip, "group": group_name}
        self.set_addrgrp_members(group_name, keep if keep else ["none"])
        log.info("Removed %s from FortiGate group %r.", to_remove, group_name)
        return {"status": "removed", "objects": to_remove, "group": group_name}

    def list_addresses(self) -> list[dict]:
        """Return all user-created address objects."""
        body = self._req("GET", "firewall/address?format=name,type,subnet,fqdn,comment")
        return body.get("results", []) if isinstance(body, dict) else []

    def list_addrgrps(self) -> list[dict]:
        """Return all address groups."""
        body = self._req("GET", "firewall/addrgrp?format=name,member,comment")
        return body.get("results", []) if isinstance(body, dict) else []

    def list_policies(self) -> list[dict]:
        """Return all firewall policies."""
        body = self._req("GET", "firewall/policy")
        return body.get("results", []) if isinstance(body, dict) else []

    def list_addrgrp_members(self, group_name: str) -> list[dict]:
        """Return list of {name, ip} dicts for current group members."""
        grp = self.get_addrgrp(group_name)
        if grp is None:
            return []
        existing = [m.get("name", "") for m in (grp.get("member") or []) if isinstance(m, dict)]
        result = []
        for obj_name in existing:
            if not obj_name or obj_name == "none":
                continue
            try:
                body = self._req("GET", f"firewall/address/{obj_name}")
                results = body.get("results", []) if isinstance(body, dict) else []
                addr = results[0] if results else {}
                subnet = str(addr.get("subnet", ""))
                ip = subnet.split("/")[0] if "/" in subnet else subnet
            except FortiGateError:
                ip = "—"
            result.append({"name": obj_name, "ip": ip})
        return result
