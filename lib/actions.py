"""Quarantine / release without any prompts or printing.

Used by the interactive CLI, by --approve and by the watch service, so every path
applies the same safety rules: IP validation, protected IPs, FortiManager workspace
locking, the pending-change guard and an honest report of whether the change is
actually active on the firewall.

Targets in FortiManager mode: every FortiGate VDOM whose policy package contains the
quarantine deny rules (directly or through the '<group>-Rules' policy block) — found
automatically — or the explicit list in FMG_TARGETS. Each target is checked and installed
on its own; the change counts as enforced only when every target has it.

Push behaviour in FortiManager mode (FMG_PUSH_MODE):
  fortimanager (default)  install from FortiManager to each target. Guarded: if a device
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
from .fortimanager import FortiManagerError, Target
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
                                # (several targets: the worst state; per target in .targets)
    detail: str = ""
    objects: list = field(default_factory=list)
    device: str = ""            # target label(s), comma separated
    backend: str = ""
    targets: list = field(default_factory=list)     # [TargetResult] in FortiManager mode

    @property
    def changed(self) -> bool:
        return self.status in ("added", "removed")


@dataclass
class TargetResult:
    target: Target
    push: str
    detail: str = ""

    @property
    def enforced(self) -> bool:
        return self.push in _OK_STATES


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
                change=lambda fmg, t: fmg.add_to_quarantine_group(ip, group, asset_name, finding_id, targets=t),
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
                change=lambda fmg, t: fmg.remove_from_quarantine_group(ip, group, targets=t),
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
    """Install a previously held change, accepting that other pending changes go along.
    Targets whose package is (nearly) empty stay blocked."""
    status = "added" if action == "QUARANTINE" else "removed"
    try:
        with config.build_fmg() as fmg, fmg.workspace(config.get("FMG_WORKSPACE", "auto")):
            targets = resolve_targets(fmg)
            results = []
            for t in targets:
                empty = _empty_package(fmg, t, action, ip)
                if empty:
                    results.append(TargetResult(t, "blocked", _blocked_detail(empty)))
                else:
                    state = _install(fmg, t, notify)
                    results.append(TargetResult(t, state, _state_detail(state, t.label)))
    except (FortiManagerError, config.ConfigError) as exc:
        raise ActionError(str(exc)) from exc
    out = Outcome(action, ip, status, False, "n/a", backend="FortiManager")
    _summarise(out, targets, results)
    log.info("%s: ip=%s push=%s targets=%s (forced, including other pending changes) actor=%s",
             action, ip, out.push, _target_log(results), actor)
    return out


def resolve_targets(fmg) -> list:
    """FMG_TARGETS / FMG_DEVICE_NAME if set, else every target whose package has the quarantine rules."""
    spec = config.target_spec()
    if spec:
        out = []
        for dev, vdom in spec:
            try:
                pkg = fmg.device_package(dev, vdom) or ""
            except FortiManagerError:
                pkg = ""
            out.append(Target(dev, vdom, pkg))
        return out
    return fmg.quarantine_targets(config.group_name())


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
    installing = auto and push_mode != "direct"

    with config.build_fmg() as fmg:
        targets = resolve_targets(fmg)
        out = Outcome(action, ip, "", False, "n/a", backend="FortiManager",
                      device=", ".join(t.label for t in targets))

        # Check BEFORE our change: afterwards the devices are "modified" because of us.
        pending, empty = {}, {}
        if installing:
            for t in targets:
                if guard != "off":
                    reason = fmg.device_pending_reason(t.device)
                    if reason:
                        log.warning("%s: ip=%s target=%s pre-check: %s", action, ip, t.label, reason)
                        pending[t] = reason
                empty[t] = _empty_package(fmg, t, action, ip)

        with fmg.workspace(config.get("FMG_WORKSPACE", "auto")) as ws:
            res = change(fmg, tuple(targets))
            out.status = res["status"]
            out.objects = res.get("objects") or [res.get("object", "")]
            if not out.changed:
                return out
            ws.commit()     # save before pushing; the lock is held until the push is done

            if not auto:
                out.push = "skipped"
                out.detail = "FMG_AUTO_INSTALL=false — the change is only in FortiManager."
                return out
            if push_mode == "direct":
                if notify:
                    notify("Pushing only the quarantine objects directly to the FortiGate…")
                try:
                    direct(config.build_fgt())
                    out.push, out.enforced = "direct", True
                except (FortiGateError, config.ConfigError) as exc:
                    out.push, out.detail = "error", f"Direct push to FortiGate failed: {exc}"
                return out
            if not targets:
                out.push = "no_device"
                out.detail = _state_detail("no_device", "")
                return out

            results = []
            for t in targets:
                why = pending.get(t)
                if empty.get(t):
                    results.append(TargetResult(t, "blocked", _blocked_detail(empty[t])))
                elif why and not why.startswith("unknown") and guard == "strict" and not push_anyway:
                    results.append(TargetResult(t, "held", (
                        f"Not pushed: {why}. Installing now would push those changes too. "
                        f"Review them in FortiManager, or push anyway.")))
                else:
                    state = _install(fmg, t, notify)
                    detail = _state_detail(state, t.label)
                    if why and state in _OK_STATES:
                        detail += f" Note: {why}."
                    results.append(TargetResult(t, state, detail))
            _summarise(out, targets, results)
    return out


# Order used to report the overall state of several targets: the first match wins.
_SEVERITY = ("blocked", "error", "aborted", "cancelled", "timeout", "no_task", "no_device", "held",
             "verify_mismatch", "warning", "done")


def _summarise(out: Outcome, targets: list, results: list) -> None:
    out.targets = results
    out.device = ", ".join(t.label for t in targets)
    if not results:
        out.push, out.enforced, out.detail = "no_device", False, _state_detail("no_device", "")
        return
    states = [r.push for r in results]
    out.enforced = all(r.enforced for r in results)
    out.push = next((s for s in _SEVERITY if s in states), states[0])
    if len(results) == 1:
        out.detail = results[0].detail
    else:
        ok = sum(r.enforced for r in results)
        out.detail = (f"{ok} of {len(results)} firewalls have the change. "
                      + " | ".join(f"{r.target.label}: {r.detail}" for r in results))


def _target_log(results: list) -> str:
    return ",".join(f"{r.target.label}={r.push}" for r in results) or "-"


def _empty_package(fmg, target: Target, action: str, ip: str) -> Optional[str]:
    """Reason to block the install because the target's policy package is (nearly) empty."""
    if not config.flag("FMG_EMPTY_PACKAGE_GUARD", default=True):
        return None
    reason = fmg.empty_package_reason(target.device, config.group_name(), vdom=target.vdom,
                                      package=target.package)
    if not reason:
        return None
    if reason.startswith("unknown"):
        log.warning("%s: ip=%s target=%s empty-package check skipped: %s", action, ip, target.label, reason)
        return None
    log.error("%s: ip=%s target=%s push BLOCKED: %s", action, ip, target.label, reason)
    return reason


def _blocked_detail(reason: str) -> str:
    return (f"Not pushed: {reason}. Restore the policy package in FortiManager (re-import the "
            f"FortiGate's policies) and install it there, or use FMG_PUSH_MODE=direct.")


def _install(fmg, target: Target, notify: Notify) -> str:
    timeout = config.number("FMG_INSTALL_TIMEOUT", 90)
    if notify:
        notify(f"Pushing config to {target.label} (waiting up to {timeout}s)…")
    try:
        return fmg.install_device_and_wait(device_name=target.device, vdom=target.vdom, timeout=timeout)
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
        "no_device": ("No FortiGate gets the quarantine rules: no policy package assigned to a device "
                      "contains them. Run --setup-fm, or set FMG_TARGETS."),
        "no_task": f"FortiManager returned no install task for {label}; the push cannot be confirmed.",
    }.get(state, f"Push to {label} FAILED (state: {state}). The change is NOT active on the firewall.")
