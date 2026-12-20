"""FortiGate 7.x/8.x direct REST API client (device-only, no FortiManager)."""
from __future__ import annotations
import http.cookiejar
import json
import logging
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Optional

from .netutil import make_ssl_context, subnet_host_ip, address_object_name, object_comment, OBJ_PREFIX

log = logging.getLogger(__name__)


class FortiGateError(Exception):
    def __init__(self, message: str, status: int = 0):
        super().__init__(message)
        self.status = status


def _is_not_found(exc: FortiGateError) -> bool:
    return exc.status == 404 or "Entry Not Found" in str(exc)


class FortiGateClient:
    """REST client for the FortiGate device API (v2).

    Auth: REST API admin token (FGT_API_KEY, preferred) or username/password session.
    """

    def __init__(
        self,
        url: str,
        username: str = "",
        password: str = "",
        api_key: str = "",
        verify_tls: bool = False,
        ca_file: str = "",
        vdom: str = "",
    ):
        self.base = url.rstrip("/")
        self._ctx = make_ssl_context(verify_tls, ca_file)
        self._csrf: Optional[str] = None
        self._api_key = api_key
        self.vdom = vdom
        self._jar = http.cookiejar.CookieJar()
        self._opener = urllib.request.build_opener(
            urllib.request.HTTPSHandler(context=self._ctx),
            urllib.request.HTTPCookieProcessor(self._jar),
        )
        if api_key:
            log.debug("Using FortiGate REST API token authentication.")
        elif username and password:
            self._login(username, password)
        else:
            raise FortiGateError("Set FGT_API_KEY, or FGT_USERNAME and FGT_PASSWORD.")

    def _login(self, username: str, password: str) -> None:
        payload = json.dumps({"username": username, "secretkey": password, "ajax": 1}).encode()
        req = urllib.request.Request(
            f"{self.base}/api/v2/authentication",
            data=payload,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with self._opener.open(req, timeout=15) as resp:
                body = json.loads(resp.read())
        except urllib.error.HTTPError as exc:
            raise FortiGateError(f"FortiGate login failed: HTTP {exc.code}", exc.code) from exc
        except (urllib.error.URLError, OSError, json.JSONDecodeError) as exc:
            raise FortiGateError(f"FortiGate login failed: {getattr(exc, 'reason', exc)}") from exc
        if body.get("status", 0) != 0:
            err = body.get("error_message") or body.get("status_message") or f"status={body.get('status')}"
            raise FortiGateError(f"FortiGate login failed: {err}")
        for cookie in self._jar:
            if "csrf" in cookie.name.lower() and cookie.value:
                self._csrf = cookie.value.strip('"')
                break
        if not self._csrf:
            raise FortiGateError("FortiGate login failed — no CSRF token in response cookies")
        log.debug("FortiGate session established.")

    def _headers(self) -> dict:
        h: dict = {"Content-Type": "application/json"}
        if self._api_key:
            h["Authorization"] = f"Bearer {self._api_key}"
        elif self._csrf:
            h["X-CSRFTOKEN"] = self._csrf
        return h

    def _req(self, method: str, path: str, data: Any = None, api: str = "cmdb") -> Any:
        url = f"{self.base}/api/v2/{api}/{path}"
        if self.vdom:
            url += ("&" if "?" in url else "?") + "vdom=" + urllib.parse.quote(self.vdom)
        payload = json.dumps(data).encode() if data is not None else None
        req = urllib.request.Request(url, data=payload, headers=self._headers(), method=method)
        try:
            with self._opener.open(req, timeout=15) as resp:
                return json.loads(resp.read() or b"{}")
        except urllib.error.HTTPError as exc:
            body_text = exc.read().decode(errors="replace")[:300]
            if exc.code == 401:
                raise FortiGateError(
                    "FortiGate rejected the credentials (401). Check FGT_API_KEY and that this host "
                    "is in the REST API admin's trusted hosts.", 401) from exc
            raise FortiGateError(f"FortiGate {method} {path} → {exc.code}: {body_text}", exc.code) from exc
        except (urllib.error.URLError, OSError) as exc:
            raise FortiGateError(f"FortiGate {method} {path} failed: {getattr(exc, 'reason', exc)}") from exc

    @staticmethod
    def _q(name: str) -> str:
        """URL-encode an object name for use in a CMDB path."""
        return urllib.parse.quote(name, safe="")

    # ── Address objects ───────────────────────────────────────────────────────

    def get_address(self, name: str) -> Optional[dict]:
        try:
            body = self._req("GET", f"firewall/address/{self._q(name)}")
        except FortiGateError as exc:
            if _is_not_found(exc):
                return None
            raise
        results = body.get("results", []) if isinstance(body, dict) else []
        return results[0] if results else None

    def ensure_address(self, name: str, ip: str, comment: str = "") -> None:
        """Create a /32 host address object if missing; refuse if it exists with another IP."""
        existing = self.get_address(name)
        if existing is not None:
            if subnet_host_ip(existing.get("subnet")) != ip:
                raise FortiGateError(
                    f"Address object {name!r} exists but points to {existing.get('subnet')!r}, "
                    f"not {ip}/32. Fix or delete it on the FortiGate, then retry."
                )
            log.debug("FortiGate address %r already exists.", name)
            return
        log.info("Creating FortiGate address object %r = %s", name, ip)
        self._req("POST", "firewall/address", {
            "name": name,
            "type": "ipmask",
            "subnet": f"{ip}/32",
            "comment": comment or object_comment(),
        })

    # ── Address groups ────────────────────────────────────────────────────────

    def get_addrgrp(self, group_name: str) -> Optional[dict]:
        """Return address group dict or None if not found."""
        try:
            body = self._req("GET", f"firewall/addrgrp/{self._q(group_name)}")
        except FortiGateError as exc:
            if _is_not_found(exc):
                return None
            raise
        results = body.get("results", []) if isinstance(body, dict) else []
        return results[0] if results else None

    @staticmethod
    def _member_names(grp: Optional[dict]) -> list[str]:
        names = [m.get("name", "") for m in ((grp or {}).get("member") or []) if isinstance(m, dict)]
        return [n for n in names if n and n != "none"]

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
            self._req("PUT", f"firewall/addrgrp/{self._q(group_name)}", payload)
            log.info("FortiGate addrgrp %r updated: %s", group_name, members)
        except FortiGateError as exc:
            if not _is_not_found(exc):
                raise
            payload["name"] = group_name
            self._req("POST", "firewall/addrgrp", payload)
            log.info("FortiGate addrgrp %r created with members: %s", group_name, members)

    def add_to_addrgrp(self, ip: str, group_name: str, asset_name: str = "", finding_id: str = "") -> dict:
        """Create the /32 address object for *ip* and add it to the quarantine group."""
        self.ensure_addrgrp(group_name)
        grp = self.get_addrgrp(group_name)
        real = self._member_names(grp)

        for name in real:
            try:
                addr = self.get_address(name)
            except FortiGateError:
                continue
            if addr and subnet_host_ip(addr.get("subnet")) == ip:
                log.warning("%s already in FortiGate group %r via %r.", ip, group_name, name)
                return {"status": "already_member", "object": name, "group": group_name}

        obj_name = address_object_name(ip)
        self.ensure_address(obj_name, ip, object_comment(asset_name, finding_id))
        self.set_addrgrp_members(group_name, real + [obj_name])
        log.info("Added %r (%s) to FortiGate group %r.", obj_name, ip, group_name)
        return {"status": "added", "object": obj_name, "group": group_name}

    def remove_from_addrgrp(self, ip: str, group_name: str) -> dict:
        """Remove the /32 address object(s) for exactly *ip* from the group."""
        grp = self.get_addrgrp(group_name)
        if grp is None:
            raise FortiGateError(f"Address group {group_name!r} not found.")
        to_remove: list[str] = []
        keep: list[str] = []
        for obj_name in self._member_names(grp):
            try:
                addr = self.get_address(obj_name)
            except FortiGateError:
                addr = None
            # Exact host match only — releasing 10.0.0.1 must never release 10.0.0.10.
            if addr and subnet_host_ip(addr.get("subnet")) == ip:
                to_remove.append(obj_name)
            else:
                keep.append(obj_name)
        if not to_remove:
            return {"status": "not_member", "ip": ip, "group": group_name}
        self.set_addrgrp_members(group_name, keep if keep else ["none"])
        log.info("Removed %s from FortiGate group %r.", to_remove, group_name)
        for obj_name in to_remove:
            if not obj_name.startswith(OBJ_PREFIX):
                continue
            try:
                self._req("DELETE", f"firewall/address/{self._q(obj_name)}")
                log.info("Deleted FortiGate address %r.", obj_name)
            except FortiGateError as exc:
                log.warning("Could not delete FortiGate address %r (still referenced?): %s", obj_name, exc)
        return {"status": "removed", "objects": to_remove, "group": group_name}

    def list_addresses(self) -> list[dict]:
        """Return all user-created address objects."""
        # FortiOS expects '|' between field names in ?format=, not ','.
        body = self._req("GET", "firewall/address?format=name|type|subnet|fqdn|comment")
        return body.get("results", []) if isinstance(body, dict) else []

    def list_addrgrps(self) -> list[dict]:
        """Return all address groups."""
        body = self._req("GET", "firewall/addrgrp?format=name|member|comment")
        return body.get("results", []) if isinstance(body, dict) else []

    def list_policies(self) -> list[dict]:
        """Return all firewall policies."""
        body = self._req("GET", "firewall/policy")
        return body.get("results", []) if isinstance(body, dict) else []

    def list_addrgrp_members(self, group_name: str) -> list[dict]:
        """Return list of {name, ip} dicts for current group members (ip '—' if not a /32 host)."""
        result = []
        for obj_name in self._member_names(self.get_addrgrp(group_name)):
            try:
                addr = self.get_address(obj_name)
                ip = subnet_host_ip(addr.get("subnet")) if addr else None
            except FortiGateError:
                ip = None
            result.append({"name": obj_name, "ip": ip or "—"})
        return result
