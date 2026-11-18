#!/usr/bin/env python3
"""
ot-fortiquarantine — Quarantine an OT asset on Fortinet infrastructure
                     based on a Tenable OT Security finding.

Usage:
    python quarantine.py [FINDING_ID]
    python quarantine.py --release [IP]
    python quarantine.py --list-sites
    python quarantine.py --setup-fm      (FortiManager mode: create group + policies)
    python quarantine.py --setup-fw      (FortiGate mode: create address group)
    python quarantine.py --config /path/to/.env FINDING_ID

Environment variables (or .env file):
    See config.example.env for the full list.

Mode is detected automatically:
    FMG_URL set → FortiManager mode (all operations via FortiManager)
    FGT_URL set, FMG_URL empty → FortiGate-direct mode (all operations via FortiGate REST API)

No external dependencies — uses only Python standard library.
"""
from __future__ import annotations
import argparse
import logging
import logging.handlers
import os
import socket
import sys
from pathlib import Path

# ── Load .env before anything else ───────────────────────────────────────────
def _load_dotenv(path: Path) -> None:
    try:
        with open(path) as f:
            for raw in f:
                line = raw.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                key, _, val = line.partition("=")
                key = key.strip()
                val = val.strip().strip('"').strip("'")
                os.environ[key] = val
    except OSError:
        pass

_script_dir = Path(__file__).parent
for _env_path in [_script_dir / ".env", Path(".env")]:
    if _env_path.exists():
        _load_dotenv(_env_path)
        break

from lib.models import Asset, Finding
from lib.tenable_ot import TenableOTClient, TenableOTError
from lib.fortimanager import FortiManagerClient, FortiManagerError
from lib.fortigate import FortiGateClient, FortiGateError


# ── Config helpers ────────────────────────────────────────────────────────────

def _require(key: str, label: str) -> str:
    val = os.environ.get(key, "").strip()
    if not val:
        _error(f"{label} is not configured. Set {key} in .env or as an env var.")
        sys.exit(1)
    return val

def _get(key: str, default: str = "") -> str:
    return os.environ.get(key, default).strip()

def _bool(key: str, default: bool = False) -> bool:
    return _get(key, "true" if default else "false").lower() in ("1", "true", "yes", "on")

def _get_mode() -> str:
    """Return 'fmg' if FortiManager is configured, 'fgt' for FortiGate-direct, '' if neither."""
    if _get("FMG_URL"):
        return "fmg"
    if _get("FGT_URL"):
        return "fgt"
    return ""


# ── Terminal helpers (no rich — plain ANSI) ───────────────────────────────────

_RESET = "\033[0m"
_BOLD  = "\033[1m"
_DIM   = "\033[2m"
_RED   = "\033[31m"
_GRN   = "\033[32m"
_YLW   = "\033[33m"
_CYN   = "\033[36m"

def _c(text: str, *codes: str) -> str:
    return "".join(codes) + text + _RESET

def _box(title: str, lines: list[str], color: str = _CYN) -> None:
    width = max(len(title), max((len(l) for l in lines), default=0)) + 4
    border = color + "─" * width + _RESET
    print(f"\n{color}┌{border}┐{_RESET}")
    print(f"{color}│{_RESET} {_BOLD}{title}{_RESET}{' ' * (width - len(title) - 1)}{color}│{_RESET}")
    print(f"{color}├{border}┤{_RESET}")
    for line in lines:
        pad = " " * (width - len(line) - 1)
        print(f"{color}│{_RESET} {line}{pad}{color}│{_RESET}")
    print(f"{color}└{border}┘{_RESET}\n")

def _error(msg: str) -> None:
    print(f"\n{_BOLD}{_RED}Error:{_RESET} {msg}\n", file=sys.stderr)

def _ok(msg: str) -> None:
    print(f"\n{_BOLD}{_GRN}✓{_RESET} {msg}\n")

def _prompt(msg: str, default: str = "") -> str:
    hint = f" [{default}]" if default else ""
    try:
        val = input(f"{_BOLD}{msg}{hint}:{_RESET} ").strip()
    except (EOFError, KeyboardInterrupt):
        print()
        sys.exit(0)
    return val or default

def _choose(prompt: str, options: list[tuple[str, str]], default: int = 0) -> int:
    """Display numbered menu, return 0-based index."""
    print(f"\n{_BOLD}{prompt}{_RESET}")
    for i, (label, desc) in enumerate(options):
        marker = _c(f"  [{i+1}]", _BOLD, _CYN)
        star = " ←" if i == default else ""
        print(f"{marker} {label}{_c(star, _DIM)}")
        if desc:
            print(f"       {_c(desc, _DIM)}")
    while True:
        raw = _prompt(f"Choice (1-{len(options)})", str(default + 1))
        try:
            idx = int(raw) - 1
            if 0 <= idx < len(options):
                return idx
        except ValueError:
            pass
        print(f"  Enter a number between 1 and {len(options)}.")

def _confirm(msg: str) -> bool:
    val = _prompt(f"{_BOLD}{_RED}{msg}{_RESET} [y/N]").lower()
    return val in ("y", "yes")


# ── Setup logging ─────────────────────────────────────────────────────────────

def _setup_logging(log_file: str, verbose: bool) -> None:
    handlers: list[logging.Handler] = []
    if verbose:
        h = logging.StreamHandler()
        h.setLevel(logging.DEBUG)
        handlers.append(h)
    if log_file:
        fh = logging.FileHandler(log_file, encoding="utf-8")
        fh.setLevel(logging.INFO)
        fh.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(name)s — %(message)s"))
        handlers.append(fh)
    syslog_host = _get("SYSLOG_HOST")
    if syslog_host:
        syslog_port  = int(_get("SYSLOG_PORT", "514"))
        syslog_proto = _get("SYSLOG_PROTO", "udp").lower()
        socktype = socket.SOCK_STREAM if syslog_proto == "tcp" else socket.SOCK_DGRAM
        try:
            sh = logging.handlers.SysLogHandler(
                address=(syslog_host, syslog_port),
                facility=logging.handlers.SysLogHandler.LOG_LOCAL0,
                socktype=socktype,
            )
            sh.setLevel(logging.INFO)
            sh.setFormatter(logging.Formatter("ot-quarantine: %(message)s"))
            handlers.append(sh)
        except OSError as exc:
            print(f"  Warning: syslog setup failed ({syslog_host}:{syslog_port}): {exc}", file=sys.stderr)
    if handlers:
        logging.basicConfig(level=logging.DEBUG, handlers=handlers)
    else:
        logging.disable(logging.CRITICAL)


# ── Display helpers ───────────────────────────────────────────────────────────

_SEV_COLOR = {"CRITICAL": _RED, "HIGH": _RED, "MEDIUM": _YLW, "LOW": _CYN, "INFO": _DIM}

def _show_finding(finding: Finding) -> None:
    sev_col = _SEV_COLOR.get(finding.severity.upper(), "")
    lines = [
        f"ID       : {_c(finding.id, _DIM)}",
        f"Type     : {finding.finding_type.upper()}",
        f"Severity : {_c(finding.severity, _BOLD, sev_col)}",
    ]
    if finding.first_seen:
        lines.append(f"First    : {finding.first_seen}")
    if finding.last_seen:
        lines.append(f"Last     : {finding.last_seen}")
    if finding.protocol or finding.port:
        proto = finding.protocol or ""
        if finding.port:
            proto += f"/{finding.port}"
        lines.append(f"Protocol : {proto}")
    if finding.description:
        lines.append(f"Desc     : {finding.description[:120]}")
    _box(finding.title, lines, _CYN)

    if finding.source_asset or finding.destination_asset:
        print(f"  {'Role':<12} {'Name':<30} {'IP':<18} {'Purdue':<8} {'Criticality'}")
        print(f"  {'─'*12} {'─'*30} {'─'*18} {'─'*8} {'─'*12}")
        for asset, role in finding.candidate_assets():
            print(f"  {role.capitalize():<12} {asset.name:<30} {(asset.primary_ip or '—'):<18} "
                  f"{str(asset.purdue_level or '—'):<8} {asset.criticality or '—'}")
        print()

def _show_recommendation(asset: Asset, role: str, reasoning: str) -> None:
    lines = [
        f"Target   : {_c(asset.display_name, _BOLD, _GRN)}  ({role})",
        f"Reasoning: {reasoning}",
    ]
    _box("Quarantine Recommendation", lines, _GRN)


# ── Subcommands ───────────────────────────────────────────────────────────────

def cmd_list_sites(args) -> None:
    client = _build_ot_client()
    print("Fetching OT Security sites…")
    try:
        sites = client.list_sites()
    except TenableOTError as exc:
        _error(str(exc)); sys.exit(1)

    if not sites:
        print("No sites found.")
        return

    print(f"\n  {'Machine ID':<38} {'Name':<20} {'Host'}")
    print(f"  {'─'*38} {'─'*20} {'─'*20}")
    for s in sites:
        print(f"  {s.get('id','—'):<38} {s.get('name','—'):<20} {s.get('host','—')}")
    print()


def cmd_setup_fm(args) -> None:
    """Create quarantine group + deny policies in FortiManager (FMG mode)."""
    group_name = _get("FMG_QUARANTINE_GROUP", "OT-Quarantine")
    print(f"\nConfiguring FortiManager for quarantine group {_c(group_name, _BOLD)}…\n")
    with _build_fmg_client() as fmg:
        existing = fmg.get_address_group(group_name)
        if existing:
            print(f"  {_c('✓', _GRN)} Address group {group_name!r} already exists.")
        else:
            fmg.create_address_group(group_name)
            print(f"  {_c('✓', _GRN)} Address group {group_name!r} created.")

        setup = getattr(args, "fm_setup", "policies")
        if setup == "group":
            print(f"\n  Skipping policy creation (--fm-setup=group).")
            _ok("FortiManager group configured.")
            return

        pkgs = fmg.get_policy_packages()
        if not pkgs:
            print(f"  {_c('!', _YLW)} No policy packages found in ADOM '{fmg.adom}'.")
            print(f"       Create a policy package in FortiManager first.")
            return
        pkg = pkgs[0]
        print(f"  Using policy package: {_c(pkg, _BOLD)}")
        result = fmg.ensure_quarantine_policies(group_name, pkg)
        if result["outbound"]:
            print(f"  {_c('✓', _GRN)} Created policy: {group_name}-Block  (deny outbound from quarantine)")
        else:
            print(f"  {_c('✓', _GRN)} Policy {group_name}-Block already exists.")
        if result["inbound"]:
            print(f"  {_c('✓', _GRN)} Created policy: {group_name}-Inbound-Block  (deny inbound to quarantine)")
        else:
            print(f"  {_c('✓', _GRN)} Policy {group_name}-Inbound-Block already exists.")

    print()
    print(f"  {_c('⚠', _YLW)}  Next steps in FortiManager:")
    print(f"     1. Move both {group_name}-Block policies to the TOP of the package")
    print(f"     2. Install the policy package to your FortiGate")
    _ok("FortiManager setup complete.")


def cmd_setup_fw(args) -> None:
    """Create quarantine address group directly on FortiGate (FGT mode)."""
    group_name = _get("FMG_QUARANTINE_GROUP", "OT-Quarantine")
    print(f"\nConfiguring FortiGate for quarantine group {_c(group_name, _BOLD)}…\n")
    fgt = _build_fgt_client()
    existing = fgt.get_addrgrp(group_name)
    if existing:
        print(f"  {_c('✓', _GRN)} Address group {group_name!r} already exists on FortiGate.")
    else:
        fgt.ensure_addrgrp(group_name, "OT quarantine group — managed by ot-fortiquarantine")
        print(f"  {_c('✓', _GRN)} Address group {group_name!r} created on FortiGate.")

    print()
    print(f"  {_c('⚠', _YLW)}  Next steps in FortiGate:")
    print(f"     1. Create a firewall policy DENYING all traffic from {group_name!r} (outbound)")
    print(f"     2. Create a firewall policy DENYING all traffic to {group_name!r} (inbound)")
    print(f"     3. Place both policies at the TOP of the firewall policy list")
    _ok("FortiGate setup complete.")


def cmd_create_group(args) -> None:
    """Alias: create address group only (no policies)."""
    mode = _get_mode()
    if mode == "fmg":
        group_name = _get("FMG_QUARANTINE_GROUP", "OT-Quarantine")
        print(f"Creating address group {group_name!r} in FortiManager…")
        with _build_fmg_client() as fmg:
            existing = fmg.get_address_group(group_name)
            if existing:
                print(f"Group {group_name!r} already exists — nothing to do.")
                return
            fmg.create_address_group(group_name, "OT quarantine group — managed by ot-fortiquarantine")
        _ok(f"Group {group_name!r} created.")
    elif mode == "fgt":
        group_name = _get("FMG_QUARANTINE_GROUP", "OT-Quarantine")
        print(f"Creating address group {group_name!r} on FortiGate…")
        fgt = _build_fgt_client()
        fgt.ensure_addrgrp(group_name, "OT quarantine group — managed by ot-fortiquarantine")
        _ok(f"Group {group_name!r} created.")
    else:
        _error("No quarantine backend configured. Set FMG_URL or FGT_URL in .env.")
        sys.exit(1)


def cmd_sync_from_fgt(args) -> None:
    """Read FortiGate address objects, groups, and policies → write into FortiManager ADOM."""
    print("\nSyncing FortiGate config → FortiManager…\n")

    fgt = _build_fgt_client()
    with _build_fmg_client() as fmg:

        # ── 1. Address objects ────────────────────────────────────────────────
        print("  [1/3] Address objects…")
        BUILTIN = {"all", "none", "FIREWALL_AUTH_PORTAL_ADDRESS"}
        addrs = fgt.list_addresses()
        created = skipped = already = 0
        for a in addrs:
            name = a.get("name", "")
            if not name or name in BUILTIN or name.startswith("FABRIC_") or name.startswith("g-") or name.startswith("wildcard"):
                skipped += 1
                continue
            path = fmg._obj_path(f"firewall/address/{name}")
            try:
                fmg._rpc("get", path)
                already += 1
                continue
            except Exception:
                pass
            obj: dict = {"name": name, "comment": a.get("comment", "")}
            t = a.get("type", "ipmask")
            if t == "ipmask":
                subnet = a.get("subnet", "")
                if not subnet:
                    skipped += 1; continue
                obj.update({"type": "ipmask", "subnet": subnet})
            elif t == "fqdn":
                obj.update({"type": "fqdn", "fqdn": a.get("fqdn", "")})
            else:
                skipped += 1; continue
            try:
                fmg._rpc("add", fmg._obj_path("firewall/address"), obj)
                created += 1
            except Exception as exc:
                print(f"       ! addr {name!r}: {exc}")
                skipped += 1
        print(f"       created={created}  already={already}  skipped={skipped}")

        # ── 2. Address groups ─────────────────────────────────────────────────
        print("  [2/3] Address groups…")
        grps = fgt.list_addrgrps()
        created = skipped = already = 0
        for g in grps:
            name = g.get("name", "")
            if not name or name in BUILTIN:
                skipped += 1; continue
            members = [m.get("name", "") for m in (g.get("member") or []) if isinstance(m, dict)]
            members = [m for m in members if m]
            if not members:
                members = ["none"]
            path = fmg._obj_path(f"firewall/addrgrp/{name}")
            try:
                fmg._rpc("get", path)
                # Update existing group members
                try:
                    fmg._rpc("update", path, {"member": members})
                    already += 1
                except Exception:
                    already += 1
                continue
            except Exception:
                pass
            try:
                fmg._rpc("add", fmg._obj_path("firewall/addrgrp"), {
                    "name": name, "member": members, "comment": g.get("comment", ""),
                })
                created += 1
            except Exception as exc:
                print(f"       ! grp {name!r}: {exc}")
                skipped += 1
        print(f"       created={created}  updated={already}  skipped={skipped}")

        # ── 3. Policies ───────────────────────────────────────────────────────
        print("  [3/3] Firewall policies…")
        pkgs = fmg.get_policy_packages()
        if not pkgs:
            print("       ! No policy packages in FortiManager — skipping policies.")
            print("         Create a package in FortiManager first, then re-run --sync-from-fgt.")
        else:
            pkg = pkgs[0]
            print(f"       Using package: {_c(pkg, _BOLD)}")
            base = f"/pm/config/adom/{fmg.adom}/pkg/{pkg}/firewall/policy"
            try:
                existing_policies = fmg._rpc("get", base) or []
                existing_names = {p.get("name", "") for p in (existing_policies if isinstance(existing_policies, list) else [])}
            except Exception:
                existing_names = set()

            policies = fgt.list_policies()
            created = skipped = already = 0
            for p in policies:
                name = p.get("name", "") or f"policy-{p.get('policyid','')}"
                if name in existing_names:
                    already += 1; continue
                def _names(lst): return [x.get("name", "") for x in (lst or []) if isinstance(x, dict) and x.get("name")]
                obj = {
                    "name": name,
                    "srcintf":    _names(p.get("srcintf")),
                    "dstintf":    _names(p.get("dstintf")),
                    "srcaddr":    _names(p.get("srcaddr")),
                    "dstaddr":    _names(p.get("dstaddr")),
                    "service":    _names(p.get("service")) or ["ALL"],
                    "action":     p.get("action", "deny"),
                    "schedule":   _names(p.get("schedule")) or ["always"],
                    "logtraffic": p.get("logtraffic", "utm"),
                    "status":     p.get("status", "enable"),
                    "comments":   p.get("comments", ""),
                }
                # skip if any critical field is empty
                if not obj["srcintf"] or not obj["dstintf"] or not obj["srcaddr"] or not obj["dstaddr"]:
                    skipped += 1; continue
                try:
                    fmg._rpc("add", base, obj)
                    created += 1
                    print(f"       + {name}")
                except Exception as exc:
                    print(f"       ! policy {name!r}: {exc}")
                    skipped += 1
            print(f"       created={created}  already={already}  skipped={skipped}")

    _ok("Sync complete — FortiGate config is now in FortiManager.")
    print(f"  {_c('⚠', _YLW)}  In FortiManager: move OT-Quarantine-Block policies to the TOP of package '{pkgs[0] if pkgs else 'default'}'.\n")


def cmd_events(args) -> None:
    """Interactive event browser — pick a finding from the last N events."""
    limit = getattr(args, "limit", 20)
    print(f"\nFetching last {limit} policy findings…")
    ot = _build_ot_client()
    findings = ot.list_recent_findings(limit)
    if not findings:
        print("No recent findings. Try  ot-quarantine <FINDING_ID>  with a known ID.")
        sys.exit(0)

    _SEV_SHORT = {"CRITICAL": _c("CRIT", _BOLD, _RED), "HIGH": _c("HIGH", _RED),
                  "MEDIUM": _c("MED ", _YLW), "LOW": _c("LOW ", _CYN), "INFO": _c("INFO", _DIM)}

    print(f"\n  {'#':<4} {'Sev':<8} {'Status':<12} {'Title':<40} {'Source':<18} {'Last seen'}")
    print(f"  {'─'*4} {'─'*7} {'─'*11} {'─'*40} {'─'*18} {'─'*19}")
    for i, f in enumerate(findings, 1):
        sev    = _SEV_SHORT.get(str(f.get("severity","")).upper(), "     ")
        status = str(f.get("status") or "")[:11]
        title  = str(f.get("policyTitle") or "—")[:39]
        srcs   = f.get("srcIps") or []
        src    = str(srcs[0])[:17] if srcs else "—"
        ts     = str(f.get("lastHitTime",""))[:19].replace("T"," ")
        print(f"  [{i:<2}] {sev:<7} {status:<12} {title:<40} {src:<18} {ts}")
    print()

    while True:
        raw = _prompt(f"Select finding (1-{len(findings)}, q=quit)")
        if raw.lower() in ("q", "quit", ""):
            sys.exit(0)
        try:
            idx = int(raw) - 1
            if 0 <= idx < len(findings):
                return findings[idx]["id"]
        except ValueError:
            pass
        print(f"  Enter a number 1-{len(findings)} or q.")


def cmd_release(args) -> None:
    """Remove an IP from the quarantine group.

    With --release <IP>: releases that specific IP.
    With --release alone: shows an interactive browser of quarantined devices.
    """
    ip = args.release  # None when called with no value
    group_name = _get("FMG_QUARANTINE_GROUP", "OT-Quarantine")
    mode = _get_mode()

    if not mode:
        _error("No quarantine backend configured. Set FMG_URL or FGT_URL in .env.")
        sys.exit(1)

    if mode == "fmg":
        _cmd_release_fmg(ip, group_name)
    else:
        _cmd_release_fgt(ip, group_name)


def _cmd_release_fmg(ip, group_name) -> None:
    if not ip:
        print(f"\nFetching quarantine group {_c(group_name, _BOLD)}…")
        with _build_fmg_client() as fmg:
            members = fmg.list_quarantine_members(group_name)
            if not members:
                print(f"\n{_c('i', _YLW)} No devices currently in {group_name!r}.")
                return

            enriched: list[tuple[str, str]] = []
            for name in members:
                try:
                    addr = fmg._rpc("get", fmg._obj_path(f"firewall/address/{name}"))
                    subnet = addr.get("subnet", "—") if isinstance(addr, dict) else "—"
                except Exception:
                    subnet = "—"
                enriched.append((name, subnet))

            print(f"\n  {'#':<4} {'Object name':<35} {'Subnet'}")
            print(f"  {'─'*4} {'─'*35} {'─'*20}")
            for i, (name, subnet) in enumerate(enriched, 1):
                print(f"  [{i:<2}] {name:<35} {subnet}")
            print()

            while True:
                raw = _prompt(f"Select device to release (1-{len(enriched)}, q=quit)")
                if raw.lower() in ("q", "quit", ""):
                    sys.exit(0)
                try:
                    idx = int(raw) - 1
                    if 0 <= idx < len(enriched):
                        chosen_name, chosen_subnet = enriched[idx]
                        if isinstance(chosen_subnet, list):
                            ip = chosen_subnet[0]
                        elif isinstance(chosen_subnet, str) and "/" in chosen_subnet:
                            ip = chosen_subnet.split("/")[0]
                        else:
                            ip = chosen_subnet
                        if ip in ("—", "", None):
                            ip = _prompt("Could not auto-detect IP. Enter IP address")
                        break
                except ValueError:
                    pass
                print(f"  Enter a number 1-{len(enriched)} or q.")

    print(f"\nReleasing {_c(ip, _BOLD, _YLW)} from group {_c(group_name, _BOLD)}…")
    if not _confirm(f"Remove {ip} from {group_name} and reinstall policy?"):
        print("Aborted."); sys.exit(0)
    with _build_fmg_client() as fmg:
        result = fmg.remove_from_quarantine_group(ip, group_name)
        if result["status"] == "not_member":
            print(f"\n{_c('i', _YLW)} {ip} is not in {group_name!r} — nothing to do.")
            sys.exit(0)
        print(f"  Removed: {result['objects']}")
        logging.getLogger(__name__).info(
            "RELEASE: ip=%s group=%s result=%s objects=%s",
            ip, group_name, result["status"], result.get("objects", []),
        )
        _do_auto_install(fmg)
    _box("Released", [f"IP address : {_c(ip, _BOLD)}", f"Group      : {group_name}",
                      f"FortiManager: {_get('FMG_URL')}"], _YLW)
    _offer_resolve_findings_for_ip(ip)


def _cmd_release_fgt(ip, group_name) -> None:
    fgt = _build_fgt_client()
    if not ip:
        print(f"\nFetching quarantine group {_c(group_name, _BOLD)} from FortiGate…")
        members = fgt.list_addrgrp_members(group_name)
        if not members:
            print(f"\n{_c('i', _YLW)} No devices currently in {group_name!r}.")
            return

        print(f"\n  {'#':<4} {'Object name':<35} {'IP'}")
        print(f"  {'─'*4} {'─'*35} {'─'*18}")
        for i, m in enumerate(members, 1):
            print(f"  [{i:<2}] {m['name']:<35} {m['ip']}")
        print()

        while True:
            raw = _prompt(f"Select device to release (1-{len(members)}, q=quit)")
            if raw.lower() in ("q", "quit", ""):
                sys.exit(0)
            try:
                idx = int(raw) - 1
                if 0 <= idx < len(members):
                    ip = members[idx]["ip"]
                    if ip in ("—", "", None):
                        ip = _prompt("Could not auto-detect IP. Enter IP address")
                    break
            except ValueError:
                pass
            print(f"  Enter a number 1-{len(members)} or q.")

    print(f"\nReleasing {_c(ip, _BOLD, _YLW)} from group {_c(group_name, _BOLD)}…")
    if not _confirm(f"Remove {ip} from {group_name}?"):
        print("Aborted."); sys.exit(0)
    try:
        result = fgt.remove_from_addrgrp(ip, group_name)
    except FortiGateError as exc:
        _error(str(exc)); sys.exit(1)
    if result["status"] == "not_member":
        print(f"\n{_c('i', _YLW)} {ip} is not in {group_name!r} — nothing to do.")
        sys.exit(0)
    logging.getLogger(__name__).info(
        "RELEASE: ip=%s group=%s result=%s objects=%s",
        ip, group_name, result["status"], result.get("objects", []),
    )
    _box("Released", [
        f"IP address : {_c(ip, _BOLD)}",
        f"Group      : {group_name}",
        f"FortiGate  : {_get('FGT_URL')}",
    ], _YLW)


def cmd_quarantine(args) -> None:
    finding_id = args.finding_id

    if not finding_id:
        finding_id = cmd_events(args)
        if not finding_id:
            print("Aborted."); sys.exit(0)

    # ── 1. Fetch finding ──────────────────────────────────────────────────────
    print(f"\nLooking up finding {_c(finding_id, _BOLD, _CYN)}…")
    ot = _build_ot_client()
    try:
        finding = ot.get_finding(finding_id)
    except TenableOTError as exc:
        _error(str(exc)); sys.exit(1)

    # ── 2. Display finding ────────────────────────────────────────────────────
    _show_finding(finding)

    # ── 3. Build candidate list ───────────────────────────────────────────────
    candidates = finding.candidate_assets()
    if not candidates:
        print("No asset records found in this finding.")
        manual_ip = _prompt("Enter IP address to quarantine (blank to abort)")
        if not manual_ip:
            print("Aborted."); sys.exit(0)
        quarantine_asset = Asset(id="manual", name=manual_ip, ip_addresses=[manual_ip])
    else:
        # ── 4. Show recommendation ────────────────────────────────────────────
        rec = finding.recommended_asset()
        if rec:
            rec_asset, rec_role, reasoning = rec
            _show_recommendation(rec_asset, rec_role, reasoning)

        # ── 5. User selects target ────────────────────────────────────────────
        options = []
        rec_idx = 0
        for i, (asset, role) in enumerate(candidates):
            label = f"{role.capitalize()}: {asset.display_name}"
            if asset.criticality:
                label += f"  [{asset.criticality}]"
            is_rec = rec and asset.id == rec[0].id
            if is_rec:
                rec_idx = i
            options.append((label, "← recommended" if is_rec else ""))
        options.append(("Enter IP manually…", ""))

        idx = _choose("Select asset to quarantine:", options, default=rec_idx)

        if idx == len(candidates):
            manual_ip = _prompt("Enter IP address")
            if not manual_ip:
                print("Aborted."); sys.exit(0)
            quarantine_asset = Asset(id="manual", name=manual_ip, ip_addresses=[manual_ip])
        else:
            quarantine_asset = candidates[idx][0]

    # ── 6. Choose IP if multiple ──────────────────────────────────────────────
    if len(quarantine_asset.ip_addresses) > 1:
        opts = [(ip, "") for ip in quarantine_asset.ip_addresses]
        idx = _choose(f"Select IP for {quarantine_asset.name}:", opts)
        ip = quarantine_asset.ip_addresses[idx]
    elif quarantine_asset.ip_addresses:
        ip = quarantine_asset.ip_addresses[0]
    else:
        _error(f"Asset {quarantine_asset.name!r} has no IP address."); sys.exit(1)

    # ── 7. Validate mode ──────────────────────────────────────────────────────
    mode = _get_mode()
    if not mode:
        _error("No quarantine backend configured. Set FMG_URL or FGT_URL in .env.")
        sys.exit(1)

    group_name = _get("FMG_QUARANTINE_GROUP", "OT-Quarantine")
    backend_label = "FortiManager" if mode == "fmg" else "FortiGate"

    # ── 8. Final confirmation ─────────────────────────────────────────────────
    print(
        f"\n{_BOLD}Summary{_RESET}\n"
        f"  Asset     : {quarantine_asset.display_name}\n"
        f"  IP address: {_c(ip, _BOLD, _RED)}\n"
        f"  Backend   : {backend_label}\n"
        f"  Group     : {group_name}\n"
        f"  Finding   : {finding_id}\n"
    )

    if not _confirm("Apply quarantine?"):
        print("Aborted."); sys.exit(0)

    # ── 9. Apply ──────────────────────────────────────────────────────────────
    if mode == "fmg":
        _quarantine_via_fmg(ip, quarantine_asset.name, group_name, finding_id)
    else:
        _quarantine_via_fgt(ip, quarantine_asset.name, group_name, finding_id)


def _do_auto_install(fmg) -> None:
    """Push full device config to the managed FortiGate. No-op if FMG_AUTO_INSTALL=false."""
    if not _bool("FMG_AUTO_INSTALL", default=True):
        print(f"  {_c('→', _DIM)} Auto-install is off — push from FortiManager when ready.")
        return
    device = fmg._get_device_name()
    label = device or "managed FortiGate"
    print(f"  {_c('⏳', _YLW)} Triggering config push to {label}…", flush=True)
    # Quick 10-second check — if the task completes fast, show it; otherwise report queued.
    state = fmg.install_device_and_wait(device_name=device, timeout=10)
    if state in ("done", "warning", "verify_mismatch"):
        _ok(f"Config pushed to {label}.")
    else:
        print(f"  {_c('→', _GRN)} Config queued — FortiManager will push to {label} in background.")


def _quarantine_via_fmg(ip: str, asset_name: str, group_name: str, finding_id: str) -> None:
    print("Connecting to FortiManager…")
    try:
        with _build_fmg_client() as fmg:
            result = fmg.add_to_quarantine_group(ip, group_name, asset_name)
            logging.getLogger(__name__).info(
                "QUARANTINE: finding=%s ip=%s asset=%s group=%s result=%s",
                finding_id, ip, asset_name, group_name, result["status"],
            )
            if result["status"] == "already_member":
                print(f"\n{_c('ℹ', _YLW)} {ip} is already in group {group_name!r} — no change needed.")
                return
            _box("Quarantine Applied", [
                f"IP address  : {_c(ip, _BOLD)}",
                f"Group       : {_c(group_name, _BOLD)}",
                f"FortiManager: {_get('FMG_URL')}",
            ], _GRN)
            _do_auto_install(fmg)
    except FortiManagerError as exc:
        _error(str(exc))
        sys.exit(1)

    _offer_resolve_finding(finding_id)


def _quarantine_via_fgt(ip: str, asset_name: str, group_name: str, finding_id: str) -> None:
    print("Connecting to FortiGate…")
    fgt = _build_fgt_client()
    try:
        result = fgt.add_to_addrgrp(ip, group_name, asset_name)
    except FortiGateError as exc:
        _error(str(exc)); sys.exit(1)

    logging.getLogger(__name__).info(
        "QUARANTINE: finding=%s ip=%s asset=%s group=%s result=%s",
        finding_id, ip, asset_name, group_name, result["status"],
    )
    if result["status"] == "already_member":
        print(f"\n{_c('ℹ', _YLW)} {ip} is already in group {group_name!r} — no change needed.")
        return
    _box("Quarantine Applied", [
        f"IP address : {_c(ip, _BOLD)}",
        f"Group      : {_c(group_name, _BOLD)}",
        f"FortiGate  : {_get('FGT_URL')}",
    ], _GRN)

    _offer_resolve_finding(finding_id)


def _offer_resolve_finding(finding_id: str, comment: str | None = None) -> None:
    if not finding_id:
        return
    print()
    ans = input("  Resolve this finding in Tenable OT Security? [y/N] ").strip().lower()
    if ans not in ("y", "yes"):
        return
    if comment is None:
        comment = input("  Comment (optional, press Enter to skip): ").strip() or None
    try:
        ot = _build_ot_client()
        ok = ot.resolve_finding(finding_id, comment=comment)
        if ok:
            _ok("Finding resolved in Tenable OT Security.")
        else:
            print(f"  {_c('!', _YLW)} Finding not found or already resolved.")
    except Exception as exc:
        print(f"  {_c('!', _YLW)} Could not resolve finding: {exc}")


def _offer_resolve_findings_for_ip(ip: str) -> None:
    """After a release, offer to resolve active OT findings for this IP with an optional comment."""
    try:
        ot = _build_ot_client()
        findings = ot.list_active_findings_for_ip(ip)
    except Exception:
        return
    if not findings:
        return
    print(f"\n  {_c(str(len(findings)), _BOLD)} active finding(s) in Tenable OT for {ip}:")
    for f in findings[:5]:
        print(f"    • {f.get('policyTitle','?')}  [{f.get('id','')}]")
    print()
    ans = input("  Resolve these findings in Tenable OT Security? [y/N] ").strip().lower()
    if ans not in ("y", "yes"):
        return
    comment = input("  Comment (optional, press Enter to skip): ").strip() or None
    resolved = 0
    for f in findings:
        try:
            if ot.resolve_finding(f["id"], comment=comment):
                resolved += 1
        except Exception:
            pass
    if resolved:
        _ok(f"Resolved {resolved} finding(s) in Tenable OT Security.")
    else:
        print(f"  {_c('!', _YLW)} No findings could be resolved.")


# ── Client factories ──────────────────────────────────────────────────────────

def _build_ot_client() -> TenableOTClient:
    url = _require("OT_URL", "OT Security URL")
    api_key = _get("OT_API_KEY")
    username = _get("OT_USERNAME")
    password = _get("OT_PASSWORD")
    site_uuid = _get("OT_SITE_UUID")
    try:
        return TenableOTClient(url=url, api_key=api_key, username=username, password=password, site_uuid=site_uuid)
    except TenableOTError as exc:
        _error(str(exc)); sys.exit(1)


def _build_fmg_client() -> FortiManagerClient:
    url = _require("FMG_URL", "FortiManager URL")
    username = _require("FMG_USERNAME", "FortiManager username")
    password = _require("FMG_PASSWORD", "FortiManager password")
    adom = _get("FMG_ADOM", "root")
    try:
        return FortiManagerClient(url=url, username=username, password=password, adom=adom)
    except FortiManagerError as exc:
        _error(str(exc)); sys.exit(1)


def _build_fgt_client() -> FortiGateClient:
    url = _require("FGT_URL", "FortiGate URL")
    username = _require("FGT_USERNAME", "FortiGate username")
    password = _require("FGT_PASSWORD", "FortiGate password")
    try:
        return FortiGateClient(url=url, username=username, password=password)
    except FortiGateError as exc:
        _error(str(exc)); sys.exit(1)


# ── Entry point ───────────────────────────────────────────────────────────────

def main() -> None:
    parser = argparse.ArgumentParser(
        prog="ot-quarantine",
        description=(
            "Quarantine an OT asset via Tenable OT Security → Fortinet\n\n"
            "  ot-quarantine                    # browse recent events\n"
            "  ot-quarantine <FINDING_ID>       # quarantine by finding ID\n"
            "  ot-quarantine --release [IP]     # remove IP from quarantine\n"
            "  ot-quarantine --setup-fm         # (FMG mode) create group + policies\n"
            "  ot-quarantine --setup-fw         # (FGT mode) create address group\n"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("finding_id", nargs="?", metavar="FINDING_ID",
                        help="Tenable OT Security event / policy-finding / vulnerability UUID")
    parser.add_argument("--release", metavar="IP", nargs="?", const="",
                        help="Remove an IP from quarantine (omit IP to browse quarantined devices)")
    parser.add_argument("--events", action="store_true",
                        help="Browse recent events (default when no ID given)")
    parser.add_argument("--limit", type=int, default=20, metavar="N",
                        help="Number of events to show in browser (default: 20)")
    parser.add_argument("--list-sites", action="store_true",
                        help="List available OT Security sites and exit")
    parser.add_argument("--create-group", action="store_true",
                        help="Create the quarantine address group (works in both modes)")
    parser.add_argument("--setup-fm", action="store_true",
                        help="(FortiManager mode) Create quarantine group + deny policies")
    parser.add_argument("--fm-setup", choices=["group", "policies"], default="policies",
                        help="With --setup-fm: 'group' only, or 'policies' (default)")
    parser.add_argument("--setup-fw", action="store_true",
                        help="(FortiGate mode) Create quarantine address group on the firewall")
    parser.add_argument("--sync-from-fgt", action="store_true",
                        help="(FMG mode) Import FortiGate address objects, groups, and policies into FortiManager")
    parser.add_argument("--config", metavar="FILE",
                        help="Path to .env config file (default: .env in script directory)")
    parser.add_argument("-v", "--verbose", action="store_true",
                        help="Enable debug logging to stderr")

    args = parser.parse_args()

    if args.config:
        _load_dotenv(Path(args.config))

    _setup_logging(_get("LOG_FILE"), args.verbose)

    if args.list_sites:
        cmd_list_sites(args)
    elif args.setup_fm:
        cmd_setup_fm(args)
    elif args.setup_fw:
        cmd_setup_fw(args)
    elif args.sync_from_fgt:
        cmd_sync_from_fgt(args)
    elif args.create_group:
        cmd_create_group(args)
    elif args.release is not None:
        cmd_release(args)
    else:
        cmd_quarantine(args)


if __name__ == "__main__":
    main()
