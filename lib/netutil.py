"""Shared helpers: IP validation, address-object naming, subnet parsing, TLS contexts."""
from __future__ import annotations
import ipaddress
import re
import ssl
from typing import Any, Iterable, Optional
from urllib.parse import urlparse

OBJ_PREFIX = "OT-Q-"
_FINDING_ID_RE = re.compile(r"^[A-Za-z0-9_.:\-]{1,128}$")


def parse_ipv4(value: str) -> str:
    """Return a normalised IPv4 host address or raise ValueError.

    Accepts "10.0.0.42" and "10.0.0.42/32". Rejects networks, IPv6 and garbage —
    quarantine always targets exactly one host.
    """
    raw = (value or "").strip()
    if raw.endswith("/32"):
        raw = raw[:-3]
    try:
        addr = ipaddress.ip_address(raw)
    except ValueError:
        raise ValueError(f"{value!r} is not a valid IP address") from None
    if addr.version != 4:
        raise ValueError(f"{value!r} is IPv6 — only IPv4 hosts can be quarantined")
    if addr.is_unspecified or addr.is_multicast or addr.is_loopback or str(addr) == "255.255.255.255":
        raise ValueError(f"{value!r} is not a quarantinable host address")
    return str(addr)


def subnet_host_ip(subnet: Any) -> Optional[str]:
    """Extract the host IP from a Fortinet 'subnet' value, only if it is a single host (/32).

    Handles the formats FortiManager and FortiGate return:
      ["10.0.0.42", "255.255.255.255"]   (FortiManager JSON-RPC)
      "10.0.0.42 255.255.255.255"        (FortiGate REST)
      "10.0.0.42/32"
    Returns None for networks or unparseable values, so callers never match on
    a substring (releasing 10.0.0.1 must not touch 10.0.0.10).
    """
    if isinstance(subnet, (list, tuple)):
        parts = [str(p) for p in subnet]
    else:
        text = str(subnet or "").strip()
        parts = text.split("/") if "/" in text else text.split()
    if not parts or not parts[0]:
        return None
    try:
        if len(parts) == 1:
            net = ipaddress.ip_network(f"{parts[0]}/32", strict=True)
        else:
            net = ipaddress.ip_network(f"{parts[0]}/{parts[1]}", strict=False)
    except ValueError:
        return None
    if net.version != 4 or net.prefixlen != 32:
        return None
    return str(net.network_address)


def address_object_name(ip: str) -> str:
    """Deterministic, collision-free address-object name for a quarantined host.

    Naming by IP (not asset name) guarantees one object per IP: an asset that was
    renamed or re-addressed can never cause an old object with a stale IP to be reused.
    The asset name goes into the object's comment instead.
    """
    return OBJ_PREFIX + ip.replace(".", "_")


def object_comment(asset_name: str = "", finding_id: str = "") -> str:
    parts = ["OT quarantine — managed by ot-fortiquarantine"]
    if asset_name:
        parts.append(f"asset={asset_name}")
    if finding_id:
        parts.append(f"finding={finding_id}")
    # FortiOS comment fields are limited to 255 chars
    return "; ".join(parts)[:255]


def validate_finding_id(finding_id: str) -> str:
    fid = (finding_id or "").strip()
    if not _FINDING_ID_RE.match(fid):
        raise ValueError(f"{finding_id!r} does not look like a Tenable OT finding/event ID")
    return fid


def host_of_url(url: str) -> str:
    try:
        return urlparse(url if "//" in url else f"//{url}").hostname or ""
    except ValueError:
        return ""


def protected_reason(ip: str, urls: Iterable[str], extra: str = "") -> Optional[str]:
    """Return why *ip* must not be quarantined, or None if it is allowed.

    Protects the tool's own infrastructure (OT Security, FortiManager, FortiGate)
    plus any IPs/CIDRs listed in PROTECTED_IPS (comma separated).
    """
    addr = ipaddress.ip_address(ip)
    for url in urls:
        host = host_of_url(url)
        if host and host == ip:
            return f"{ip} is the management address in {url} — quarantining it would cut off the tool itself"
    for item in (extra or "").replace(";", ",").split(","):
        item = item.strip()
        if not item:
            continue
        try:
            if addr in ipaddress.ip_network(item, strict=False):
                return f"{ip} is listed in PROTECTED_IPS ({item})"
        except ValueError:
            continue
    return None


def make_ssl_context(verify: bool, ca_file: str = "") -> ssl.SSLContext:
    """TLS context honouring TLS_VERIFY / TLS_CA_FILE.

    verify=False keeps the historic lab behaviour (self-signed certs accepted).
    verify=True validates the chain and hostname; ca_file lets customers trust a
    private CA or the device's own self-signed certificate without disabling checks.
    """
    if not verify:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        return ctx
    ctx = ssl.create_default_context(cafile=ca_file or None)
    return ctx
