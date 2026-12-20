"""Configuration helpers shared by the CLI and the watch service.

All settings come from environment variables (filled from .env / config.env).
Client builders raise ConfigError instead of exiting, so non-interactive code
(watch mode, approvals) can handle problems without killing the process.
"""
from __future__ import annotations
import logging
import os

from .tenable_ot import TenableOTClient, TenableOTError
from .fortimanager import FortiManagerClient, FortiManagerError
from .fortigate import FortiGateClient, FortiGateError

log = logging.getLogger(__name__)


class ConfigError(Exception):
    pass


def get(key: str, default: str = "") -> str:
    return os.environ.get(key, default).strip()


def flag(key: str, default: bool = False) -> bool:
    return get(key, "true" if default else "false").lower() in ("1", "true", "yes", "on")


def number(key: str, default: int) -> int:
    raw = get(key)
    if not raw:
        return default
    try:
        return int(raw)
    except ValueError:
        log.warning("%s=%r is not a number — using %s.", key, raw, default)
        return default


def csv(key: str) -> list[str]:
    return [p.strip() for p in get(key).replace(";", ",").split(",") if p.strip()]


def require(key: str, label: str) -> str:
    val = get(key)
    if not val:
        raise ConfigError(f"{label} is not configured. Set {key} in .env or as an env var.")
    return val


def tls() -> dict:
    return {"verify_tls": flag("TLS_VERIFY"), "ca_file": get("TLS_CA_FILE")}


def mode() -> str:
    """'fmg' if FortiManager is configured, 'fgt' for FortiGate-direct, '' if neither."""
    if get("FMG_URL"):
        return "fmg"
    if get("FGT_URL"):
        return "fgt"
    return ""


def group_name() -> str:
    return get("FMG_QUARANTINE_GROUP", "OT-Quarantine")


def target_spec() -> list[tuple]:
    """Explicit FortiManager install targets as [(device, vdom), …], or [] for auto-discovery.

    FMG_TARGETS=fgt-hall1,fgt-hall2/ot   (device or device/vdom, comma separated)
    FMG_DEVICE_NAME=fgt-hall1            (older single-device setting, VDOM from FGT_VDOM)
    """
    out = []
    for item in csv("FMG_TARGETS"):
        dev, _, vdom = item.partition("/")
        if dev.strip():
            out.append((dev.strip(), vdom.strip() or "root"))
    if not out and get("FMG_DEVICE_NAME"):
        out.append((get("FMG_DEVICE_NAME"), get("FGT_VDOM", "root") or "root"))
    return out


def management_urls() -> list[str]:
    return [get("OT_URL"), get("FMG_URL"), get("FGT_URL")]


def fgt_configured() -> bool:
    return bool(get("FGT_URL") and (get("FGT_API_KEY") or (get("FGT_USERNAME") and get("FGT_PASSWORD"))))


def build_ot() -> TenableOTClient:
    url = require("OT_URL", "OT Security URL")
    try:
        return TenableOTClient(url=url, api_key=get("OT_API_KEY"), username=get("OT_USERNAME"),
                               password=get("OT_PASSWORD"), site_uuid=get("OT_SITE_UUID"), **tls())
    except TenableOTError as exc:
        raise ConfigError(str(exc)) from exc


def build_fmg() -> FortiManagerClient:
    url = require("FMG_URL", "FortiManager URL")
    api_key = get("FMG_API_KEY")
    username = password = ""
    if not api_key:
        username = require("FMG_USERNAME", "FortiManager username (or FMG_API_KEY)")
        password = require("FMG_PASSWORD", "FortiManager password (or FMG_API_KEY)")
    try:
        return FortiManagerClient(url=url, username=username, password=password, api_key=api_key,
                                  adom=get("FMG_ADOM", "root"), vdom=get("FGT_VDOM", "root"), **tls())
    except FortiManagerError as exc:
        raise ConfigError(str(exc)) from exc


def build_fgt() -> FortiGateClient:
    url = require("FGT_URL", "FortiGate URL")
    api_key = get("FGT_API_KEY")
    username = password = ""
    if not api_key:
        username = require("FGT_USERNAME", "FortiGate username (or FGT_API_KEY)")
        password = require("FGT_PASSWORD", "FortiGate password (or FGT_API_KEY)")
    try:
        return FortiGateClient(url=url, username=username, password=password, api_key=api_key,
                               vdom=get("FGT_VDOM"), **tls())
    except FortiGateError as exc:
        raise ConfigError(str(exc)) from exc
