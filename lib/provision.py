"""Create least-privilege API accounts for ot-quarantine on FortiManager / FortiGate.

Run once by the installer with an administrator login that is used for this step only
and never stored. The result is a dedicated API user whose rights cover exactly what
ot-quarantine does, restricted to the IP of the host running the tool.

FortiManager (7.2.2+ required for API keys)
  profile  'ot-quarantine'      Policy & Objects   read-write   address objects, quarantine group, deny policies
                                ADOM policy pkgs   read-write   (same, required on FortiManager 7.x/8.0)
                                Device Manager     read         find the managed FortiGate
                                Device config      read-write   write the objects to the device database
                                Deploy management  read-write   install to the FortiGate
                                ADOM lock          read-write   workspace mode lock / commit / unlock
                                everything else    none
  API user 'ot-quarantine-api'  JSON API read-write, limited to one ADOM, trusted host = this server
  The key itself is generated with one FortiManager CLI command (shown by the installer).

FortiGate
  profile  'ot-quarantine'      Firewall → Address read-write, everything else none
  API user 'ot-quarantine-api'  REST API admin in one VDOM, trusted host = this server; token generated here.

One API user per server: an existing 'ot-quarantine-api' is only reused when its trusted host
is this server. If it belongs to another server (or allows any host), it is left untouched and
'ot-quarantine-api-<ip-with-dashes>' is used instead, so the other installation keeps working.
"""
from __future__ import annotations
import logging
import re
import secrets
import socket
from dataclasses import dataclass, field
from typing import Optional

from .fortimanager import FortiManagerClient, FortiManagerError
from .fortigate import FortiGateClient, FortiGateError
from .netutil import host_of_url

log = logging.getLogger("ot-quarantine")

DEFAULT_USER = "ot-quarantine-api"
DEFAULT_PROFILE = "ot-quarantine"
COMMENT = "Least-privilege API account for ot-fortiquarantine (created by its installer)"

FMG_MIN_VERSION = (7, 2, 2)
FMG_RIGHTS = {
    "policy-objects": "read-write",
    "adom-policy-packages": "read-write",   # FMG 7.x/8.0: ADOM objects + policy packages live here
                                            # (without it: "-11 No permission" on /pm/config/adom/...)
    "device-manager": "read",
    "device-config": "read-write",
    "deploy-management": "read-write",
    "adom-lock": "read-write",
}

FGT_GROUPS_NONE = ("secfabgrp", "ftviewgrp", "authgrp", "sysgrp", "netgrp", "loggrp",
                   "vpngrp", "utmgrp", "wanoptgrp", "wifi")
FGT_FW_PERMISSIONS = {"address": "read-write", "policy": "none", "service": "none",
                      "schedule": "none", "others": "none"}

_LEVEL = {0: "none", 1: "read", 2: "read-write"}


class ProvisionError(Exception):
    pass


@dataclass
class Result:
    device: str                         # fmg | fgt
    user: str
    profile: str
    trusted_host: str
    api_key: str = ""                   # empty when it must be generated manually (FortiManager)
    manual_key_steps: list = field(default_factory=list)
    workspace: str = ""                 # FortiManager: on | off | auto
    rights: dict = field(default_factory=dict)
    warnings: list = field(default_factory=list)

    def as_lines(self) -> list[str]:
        """KEY=VALUE lines the bash installer can parse without jq or python."""
        out = [f"OTQ_DEVICE={self.device}", f"OTQ_USER={self.user}", f"OTQ_PROFILE={self.profile}",
               f"OTQ_TRUSTED_HOST={self.trusted_host}", f"OTQ_API_KEY={self.api_key}",
               f"OTQ_WORKSPACE={self.workspace}"]
        out += [f"OTQ_RIGHT={k}:{v}" for k, v in self.rights.items()]
        out += [f"OTQ_WARNING={w}" for w in self.warnings]
        out += [f"OTQ_MANUAL={s}" for s in self.manual_key_steps]
        return out


def local_ip_towards(url: str) -> str:
    """IP address this host uses to reach *url* (the address the device will see)."""
    host = host_of_url(url)
    if not host:
        raise ProvisionError(f"Cannot parse a host from {url!r}.")
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.connect((host, 443))          # UDP connect sends nothing, it only selects the route
        return s.getsockname()[0]


def _level(v) -> str:
    return _LEVEL.get(v, str(v)) if isinstance(v, int) else str(v or "none").lower()


def host_user_name(base: str, trusted_host: str) -> str:
    """Per-server API user name, e.g. ot-quarantine-api-10-0-0-52 (max 33 characters)."""
    return f"{base}-{trusted_host.replace('.', '-')}"


def _hosts_from(entries) -> set:
    """Normalise trusted-host entries to a set of 'ip/mask' strings. Unset slots are dropped,
    an 'any' entry (0.0.0.0 0.0.0.0) is kept as '0.0.0.0/0.0.0.0'."""
    out = set()
    for e in entries:
        parts = e.split() if isinstance(e, str) else [str(x) for x in (e or [])]
        if len(parts) == 1 and "/" in parts[0]:
            parts = parts[0].split("/", 1)
        if len(parts) != 2 or parts == ["255.255.255.255", "255.255.255.255"]:
            continue                                     # FortiManager's 'not set' placeholder
        out.add(f"{parts[0]}/{parts[1]}")
    return out


def _pick_user(user: str, trusted_host: str, hosts_of, res: Result) -> str:
    """Choose an API user name that is free or already bound to *trusted_host* alone.
    *hosts_of(name)* returns None when the user does not exist, else its trusted hosts.
    Never takes over a user that serves another host — that would silently cut it off."""
    mine = {f"{trusted_host}/255.255.255.255"}
    candidates = [user]
    if user == DEFAULT_USER:
        candidates.append(host_user_name(user, trusted_host))
    for name in candidates:
        hosts = hosts_of(name)
        if hosts is None or hosts == mine:
            if name != user:
                res.warnings.append(
                    f"API user '{user}' already belongs to another host "
                    f"({', '.join(sorted(h.split('/')[0] for h in hosts_of(user) or [])) or 'any'}) "
                    f"— left untouched; using '{name}' for this server.")
            return name
    owners = ", ".join(sorted(h.split("/")[0] for h in hosts_of(candidates[-1]) or [])) or "any host"
    raise ProvisionError(
        f"API user '{candidates[-1]}' already exists for {owners}, not for this server "
        f"({trusted_host}). Changing it would cut off the other installation. "
        f"Delete it on the device if it is no longer used, or choose another user name.")


def parse_version(text: str) -> Optional[tuple]:
    m = re.search(r"(\d+)\.(\d+)\.(\d+)", str(text or ""))
    return tuple(int(x) for x in m.groups()) if m else None


# ── FortiManager ──────────────────────────────────────────────────────────────

def provision_fmg(fmg: FortiManagerClient, trusted_host: str, *, user: str = DEFAULT_USER,
                  profile: str = DEFAULT_PROFILE) -> Result:
    """*fmg* must be logged in as an administrator allowed to manage admin accounts."""
    res = Result("fmg", user, profile, trusted_host)

    status = fmg._rpc("get", "/sys/status")
    version = parse_version(status.get("Version") if isinstance(status, dict) else "")
    if version and version < FMG_MIN_VERSION:
        raise ProvisionError(
            f"FortiManager {'.'.join(map(str, version))} does not support API keys "
            f"(7.2.2 or newer needed). Use admin username + password instead.")
    if not version:
        res.warnings.append("Could not read the FortiManager version — API keys need 7.2.2 or newer.")

    # Workspace mode is read now, as admin, so the API user needs no system-settings rights.
    mode = fmg.workspace_mode()
    res.workspace = {"normal": "on", "disabled": "off"}.get(mode, "auto")
    if mode == "workflow":
        res.warnings.append("FortiManager is in workflow mode, which ot-quarantine does not support.")

    # 1. Admin profile with exactly the rights we need
    base = "/cli/global/system/admin/profile"
    body = {"profileid": profile, "description": COMMENT, **FMG_RIGHTS}
    if _fmg_exists(fmg, f"{base}/{profile}"):
        fmg._rpc("update", f"{base}/{profile}", body)
        log.info("Updated FortiManager admin profile %r.", profile)
    else:
        fmg._rpc("add", base, body)
        log.info("Created FortiManager admin profile %r.", profile)

    # Read back and switch off anything the profile grants beyond our list
    # (defaults for unlisted rights differ between FortiManager versions).
    current = fmg._rpc("get", f"{base}/{profile}")
    current = current if isinstance(current, dict) else {}
    for key, val in current.items():
        lvl = _level(val) if key not in ("profileid", "description", "type", "scope") else "none"
        if key in FMG_RIGHTS or lvl not in ("read", "read-write"):
            continue
        try:
            fmg._rpc("update", f"{base}/{profile}", {key: "none"})
        except FortiManagerError as exc:
            res.warnings.append(f"Profile keeps '{key}={lvl}' (could not set to none: {exc}).")
    current = fmg._rpc("get", f"{base}/{profile}")
    current = current if isinstance(current, dict) else {}
    res.rights = {k: _level(current.get(k)) for k in FMG_RIGHTS}
    for k, want in FMG_RIGHTS.items():
        if res.rights[k] != want:
            res.warnings.append(f"Profile right '{k}' is '{res.rights[k]}', expected '{want}'.")

    # 2. API user: JSON API read-write, one ADOM, one trusted host
    ubase = "/cli/global/system/admin/user"

    def fmg_hosts(name):
        try:
            u = fmg._rpc("get", f"{ubase}/{name}")
        except FortiManagerError as exc:
            if _not_found(exc):
                return None
            raise
        u = u if isinstance(u, dict) else {}
        return (_hosts_from(u.get(f"trusthost{i}") for i in range(1, 11) if u.get(f"trusthost{i}"))
                or {"0.0.0.0/0.0.0.0"})                  # none set = any host

    user = res.user = _pick_user(user, trusted_host, fmg_hosts, res)
    ubody = {
        "userid": user,
        "user_type": "api",
        "profileid": profile,
        "rpc-permit": "read-write",
        "adom": [{"adom-name": fmg.adom}],
        "trusthost1": f"{trusted_host} 255.255.255.255",
        "description": COMMENT,
    }
    exists = fmg_hosts(user) is not None
    try:
        fmg._rpc("update" if exists else "add", f"{ubase}/{user}" if exists else ubase, ubody)
    except FortiManagerError as exc:
        if "password" not in str(exc).lower():
            raise
        # Some versions require a password even for API users: set a random one nobody knows.
        ubody["password"] = secrets.token_urlsafe(32)
        fmg._rpc("update" if exists else "add", f"{ubase}/{user}" if exists else ubase, ubody)
    log.info("%s FortiManager API user %r (trusted host %s).", "Updated" if exists else "Created", user, trusted_host)

    # 3. Key generation is a CLI/GUI action on FortiManager.
    res.manual_key_steps = [
        f"FortiManager CLI:  execute api-user generate-key {user}",
        f"or GUI:            System Settings > Administrators > {user} > Regenerate API Key",
    ]
    return res


def _fmg_exists(fmg: FortiManagerClient, path: str) -> bool:
    try:
        fmg._rpc("get", path)
        return True
    except FortiManagerError as exc:
        if _not_found(exc):
            return False
        raise


def _not_found(exc: Exception) -> bool:
    msg = str(exc)
    return "does not exist" in msg or "error -3:" in msg or "No data" in msg


# ── FortiGate ─────────────────────────────────────────────────────────────────

def provision_fgt(fgt: FortiGateClient, trusted_host: str, *, user: str = DEFAULT_USER,
                  profile: str = DEFAULT_PROFILE, vdom: str = "root") -> Result:
    """*fgt* must be logged in as a super_admin (only those may create API admins)."""
    res = Result("fgt", user, profile, trusted_host)

    prof = {"name": profile, "comments": COMMENT, "fwgrp": "custom",
            "fwgrp-permission": dict(FGT_FW_PERMISSIONS),
            **{g: "none" for g in FGT_GROUPS_NONE}}
    _fgt_upsert(fgt, "system/accprofile", profile, prof)

    def fgt_hosts(name):
        try:
            body = fgt._req("GET", f"system/api-user/{fgt._q(name)}")
        except FortiGateError as exc:
            if exc.status != 404:
                raise
            return None
        u = ((body or {}).get("results") or [{}])[0] if isinstance(body, dict) else {}
        return _hosts_from(t.get("ipv4-trusthost", "") for t in (u.get("trusthost") or [])
                           if isinstance(t, dict)) or {"0.0.0.0/0.0.0.0"}   # none set = any host

    user = res.user = _pick_user(user, trusted_host, fgt_hosts, res)
    api_user = {
        "name": user,
        "comments": COMMENT,
        "accprofile": profile,
        "vdom": [{"name": vdom or "root"}],
        "trusthost": [{"id": 1, "type": "ipv4-trusthost",
                       "ipv4-trusthost": f"{trusted_host} 255.255.255.255"}],
        "cors-allow-origin": "",
    }
    _fgt_upsert(fgt, "system/api-user", user, api_user)

    body = fgt._req("POST", "system/api-user/generate-key", {"api-user": user}, api="monitor")
    token = ((body or {}).get("results") or {}).get("access_token", "") if isinstance(body, dict) else ""
    if not token:
        raise ProvisionError(f"FortiGate did not return a token for {user!r}: {body!r}")
    res.api_key = token

    # Read back what the FortiGate actually stored.
    stored = fgt._req("GET", f"system/accprofile/{fgt._q(profile)}")
    stored = ((stored or {}).get("results") or [{}])[0] if isinstance(stored, dict) else {}
    res.rights = {"fwgrp": str(stored.get("fwgrp", "?"))}
    res.rights.update({f"fw.{k}": str((stored.get("fwgrp-permission") or {}).get(k, "?"))
                       for k in FGT_FW_PERMISSIONS})
    for g in FGT_GROUPS_NONE:
        if g in stored and str(stored[g]) != "none":
            res.warnings.append(f"Profile group '{g}' is '{stored[g]}', expected 'none'.")
    if res.rights.get("fw.address") != "read-write":
        res.warnings.append("Profile does not grant address read-write — quarantine will fail.")
    return res


def _fgt_upsert(fgt: FortiGateClient, path: str, name: str, body: dict) -> None:
    try:
        fgt._req("GET", f"{path}/{fgt._q(name)}")
        exists = True
    except FortiGateError as exc:
        if exc.status != 404:
            raise
        exists = False
    if exists:
        fgt._req("PUT", f"{path}/{fgt._q(name)}", body)
        log.info("Updated FortiGate %s %r.", path, name)
    else:
        fgt._req("POST", path, body)
        log.info("Created FortiGate %s %r.", path, name)
