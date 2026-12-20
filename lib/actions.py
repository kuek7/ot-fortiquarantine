"""Quarantine / release without any prompts or printing.

Used by the interactive CLI, by --approve and by the watch service, so every path
applies the same safety rules: IP validation, protected IPs, FortiManager workspace
locking, the pending-change guard and an honest report of whether the change is
actually active on the firewall.

Push behaviour in FortiManager mode (FMG_PUSH_MODE):
  fortimanager (default)  install from FortiManager to the device. Guarded: if the device
                          already had other pending changes, or the FortiGate is out of sync,
                          the push is held (FMG_PUSH_GUARD=strict) because an install would
                          carry those changes too.
                          Always (FMG_EMPTY_PACKAGE_GUARD=on): if the device's policy package
                          is empty or holds only the quarantine rules — typical after a
                          FortiManager reset — the push is blocked, because the install would
                          delete every other rule on the FortiGate. "Push anyway" does not
                          override this.
  direct                 write the change to FortiManager AND push only the quarantine
                          address object + group straight to the FortiGate REST API.
                          Nothing else is installed. Requires FGT_URL + credentials.
"""
from __future__ import annotations
import logging
from dataclasses import dataclass, field
from typing import Callable, Optional

from . import config
from .fortimanager import FortiManagerError
from .fortigate import FortiGateError
from .netutil import parse_ipv4, protected_reason

log = logging.getLogger("ot-quarantine")

_OK_STATES = ("done", "warning", "verify_mismatch")


class ActionError(Exception):
    """The change could not be made (bad input, protected IP, backend error)."""


@dataclass
class Outcome:
    action: str                 # QUARANTINE | RELEASE
    ip: str
    status: str                 # added | already_member | removed | not_member
    enforced: bool              # True only when the firewall is confirmed to have the change
    push: str                   # done | warning | verify_mismatch | direct | skipped | held | blocked |
                                # timeout | error | no_device | no_task | n/a
    detail: str = ""
    objects: list = field(default_factory=list)
    device: str = ""
    backend: str = ""

    @property
    def changed(self) -> bool:
        return self.status in ("added", "removed")


Notify = Optional[Callable[[str], None]]


def check_ip(raw: str) -> str:
    """Validate an IPv4 host and refuse protected addresses."""
    try:
        ip = parse_ipv4(raw)
    except ValueError as exc:
        raise ActionError(str(exc)) from None
    reason = protected_reason(ip, config.management_urls(), config.get("PROTECTED_IPS"))
    if reason:
        log.warning("BLOCKED: ip=%s reason=%s", ip, reason)
        raise ActionError(f"Refusing to quarantine: {reason}.")
    return ip


def quarantine(ip: str, asset_name: str = "", finding_id: str = "", *,
               push_anyway: bool = False, notify: Notify = None, actor: str = "") -> Outcome:
    ip = check_ip(ip)
    group = config.group_name()
    mode = _mode()
    try:
        if mode == "fgt":
            fgt = config.build_fgt()
            res = fgt.add_to_addrgrp(ip, group, asset_name, finding_id)
            out = Outcome("QUARANTINE", ip, res["status"], res["status"] == "added", "direct",
                          objects=[res.get("object", "")], backend="FortiGate")
        else:
            out = _apply_fmg(
                "QUARANTINE", ip,
                change=lambda fmg: fmg.add_to_quarantine_group(ip, group, asset_name, finding_id),
                direct=lambda fgt: fgt.add_to_addrgrp(ip, group, asset_name, finding_id),
                push_anyway=push_anyway, notify=notify,
            )
    except (FortiManagerError, FortiGateError, config.ConfigError) as exc:
        log.error("QUARANTINE: finding=%s ip=%s result=error actor=%s detail=%s", finding_id, ip, actor, exc)
        raise ActionError(str(exc)) from exc
    log.info("QUARANTINE: finding=%s ip=%s asset=%s group=%s result=%s push=%s enforced=%s actor=%s",
             finding_id, ip, asset_name, group, out.status, out.push, out.enforced, actor)
    return out


def release(ip: str, *, push_anyway: bool = False, notify: Notify = None, actor: str = "") -> Outcome:
    try:
        ip = parse_ipv4(ip)
    except ValueError as exc:
        raise ActionError(str(exc)) from None
    group = config.group_name()
    mode = _mode()
    try:
        if mode == "fgt":
            fgt = config.build_fgt()
            res = fgt.remove_from_addrgrp(ip, group)
            out = Outcome("RELEASE", ip, res["status"], res["status"] == "removed", "direct",
                          objects=res.get("objects", []), backend="FortiGate")
        else:
            out = _apply_fmg(
                "RELEASE", ip,
                change=lambda fmg: fmg.remove_from_quarantine_group(ip, group),
                direct=lambda fgt: fgt.remove_from_addrgrp(ip, group),
                push_anyway=push_anyway, notify=notify,
            )
    except (FortiManagerError, FortiGateError, config.ConfigError) as exc:
        log.error("RELEASE: ip=%s result=error actor=%s detail=%s", ip, actor, exc)
        raise ActionError(str(exc)) from exc
    log.info("RELEASE: ip=%s group=%s result=%s objects=%s push=%s enforced=%s actor=%s",
             ip, group, out.status, out.objects, out.push, out.enforced, actor)
    return out


def push_now(action: str, ip: str, *, notify: Notify = None, actor: str = "") -> Outcome:
    """Install a previously held change, accepting that other pending changes go along."""
    status = "added" if action == "QUARANTINE" else "removed"
    try:
        with config.build_fmg() as fmg, fmg.workspace(config.get("FMG_WORKSPACE", "auto")):
            device = fmg._get_device_name()
            empty = _empty_package(fmg, device, action, ip)
            if empty:
                return Outcome(action, ip, status, False, "blocked", device=device,
                               backend="FortiManager", detail=_blocked_detail(empty))
            state = _install(fmg, device, notify)
    except (FortiManagerError, config.ConfigError) as exc:
        raise ActionError(str(exc)) from exc
    log.info("%s: ip=%s push=%s (forced, including other pending changes) actor=%s", action, ip, state, actor)
    return Outcome(action, ip, status,
                   state in _OK_STATES, state, device=device, backend="FortiManager",
                   detail=_state_detail(state, device))


# ── internals ─────────────────────────────────────────────────────────────────

def _mode() -> str:
    mode = config.mode()
    if not mode:
        raise ActionError("No quarantine backend configured. Set FMG_URL or FGT_URL in .env.")
    return mode


def _apply_fmg(action: str, ip: str, *, change, direct, push_anyway: bool, notify: Notify) -> Outcome:
    push_mode = config.get("FMG_PUSH_MODE", "fortimanager").lower()
    auto = config.flag("FMG_AUTO_INSTALL", default=True)
    guard = config.get("FMG_PUSH_GUARD", "strict").lower()
    if push_mode == "direct" and auto and not config.fgt_configured():
        raise ActionError("FMG_PUSH_MODE=direct needs FGT_URL and FGT_API_KEY (or FGT_USERNAME/FGT_PASSWORD).")

    with config.build_fmg() as fmg:
        device = fmg._get_device_name()
        out = Outcome(action, ip, "", False, "n/a", device=device, backend="FortiManager")

        # Check BEFORE our change: afterwards the device is "modified" because of us.
        pending = None
        if auto and push_mode != "direct" and guard != "off" and device:
            pending = fmg.device_pending_reason(device)
            if pending:
                log.warning("%s: ip=%s device=%s pre-check: %s", action, ip, device, pending)
        empty = _empty_package(fmg, device, action, ip) if auto and push_mode != "direct" else None

        with fmg.workspace(config.get("FMG_WORKSPACE", "auto")) as ws:
            res = change(fmg)
            out.status = res["status"]
            out.objects = res.get("objects") or [res.get("object", "")]
            if not out.changed:
                return out
            ws.commit()     # save before pushing; the lock is held until the push is done

            if not auto:
                out.push = "skipped"
                out.detail = "FMG_AUTO_INSTALL=false — the change is only in FortiManager."
            elif push_mode == "direct":
                if notify:
                    notify(f"Pushing only the quarantine objects directly to the FortiGate…")
                try:
                    direct(config.build_fgt())
                    out.push, out.enforced = "direct", True
                except (FortiGateError, config.ConfigError) as exc:
                    out.push, out.detail = "error", f"Direct push to FortiGate failed: {exc}"
            elif empty:
                out.push, out.detail = "blocked", _blocked_detail(empty)
            elif pending and not pending.startswith("unknown") and guard == "strict" and not push_anyway:
                out.push = "held"
                out.detail = (f"Not pushed: {pending}. Installing now would push those changes too. "
                              f"Review them in FortiManager, or push anyway.")
            else:
                state = _install(fmg, device, notify)
                out.push, out.enforced = state, state in _OK_STATES
                out.detail = _state_detail(state, device)
                if pending and out.enforced:
                    out.detail += f" Note: {pending}."
    return out


def _empty_package(fmg, device: str, action: str, ip: str) -> Optional[str]:
    """Reason to block the install because the device's policy package is (nearly) empty."""
    if not device or not config.flag("FMG_EMPTY_PACKAGE_GUARD", default=True):
        return None
    reason = fmg.empty_package_reason(device, config.group_name())
    if not reason:
        return None
    if reason.startswith("unknown"):
        log.warning("%s: ip=%s device=%s empty-package check skipped: %s", action, ip, device, reason)
        return None
    log.error("%s: ip=%s device=%s push BLOCKED: %s", action, ip, device, reason)
    return reason


def _blocked_detail(reason: str) -> str:
    return (f"Not pushed: {reason}. Restore the policy package in FortiManager (re-import the "
            f"FortiGate's policies) and install it there, or use FMG_PUSH_MODE=direct.")


def _install(fmg, device: str, notify: Notify) -> str:
    timeout = config.number("FMG_INSTALL_TIMEOUT", 90)
    if notify:
        notify(f"Pushing config to {device or 'managed FortiGate'} (waiting up to {timeout}s)…")
    try:
        return fmg.install_device_and_wait(device_name=device, timeout=timeout)
    except FortiManagerError as exc:
        log.error("install failed: %s", exc)
        return "error"


def _state_detail(state: str, device: str) -> str:
    label = device or "the managed FortiGate"
    return {
        "done": f"Config pushed to {label}.",
        "warning": f"Config pushed to {label} with warnings — review the task in FortiManager.",
        "verify_mismatch": f"Config pushed to {label}; FortiManager's verification step complained — review the task.",
        "timeout": f"Push to {label} did not finish in time. Check Task Monitor before assuming it is active.",
        "no_device": "No managed FortiGate found in the ADOM. Set FMG_DEVICE_NAME.",
        "no_task": f"FortiManager returned no install task for {label}; the push cannot be confirmed.",
    }.get(state, f"Push to {label} FAILED (state: {state}). The change is NOT active on the firewall.")
