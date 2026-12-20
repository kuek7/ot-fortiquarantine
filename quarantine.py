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
import ipaddress
import logging
import logging.handlers
import os
import re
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

from lib import actions, config, watch
from lib.models import Asset, Finding
from lib.tenable_ot import TenableOTClient, TenableOTError
from lib.fortimanager import FortiManagerClient, FortiManagerError
from lib.fortigate import FortiGateClient, FortiGateError
from lib.netutil import parse_ipv4, validate_finding_id


# ── Config helpers (thin wrappers around lib.config) ──────────────────────────

_get = config.get
_bool = config.flag
_int = config.number
_get_mode = config.mode

def _checked_ip(raw: str) -> str:
    """Validate an IPv4 host and refuse protected addresses. Exits on failure."""
    try:
        return actions.check_ip(raw)
    except actions.ActionError as exc:
        _error(str(exc)); sys.exit(1)

def _actor() -> str:
    """Who ran the command, for the audit log (OS user, or OT_ACTOR if the wrapper sets it)."""
    import getpass
    try:
        user = getpass.getuser()
    except Exception:
        user = "unknown"
    return _get("OT_ACTOR") or os.environ.get("SUDO_USER") or user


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

_ANSI_RE = re.compile(r"\033\[[0-9;]*m")

def _vlen(text: str) -> int:
    """Visible length — ignores ANSI colour codes so boxes line up."""
    return len(_ANSI_RE.sub("", text))

def _box(title: str, lines: list[str], color: str = _CYN) -> None:
    width = max(_vlen(title), max((_vlen(l) for l in lines), default=0)) + 4
    border = color + "─" * width + _RESET
    print(f"\n{color}┌{border}┐{_RESET}")
    print(f"{color}│{_RESET} {_BOLD}{title}{_RESET}{' ' * (width - _vlen(title) - 1)}{color}│{_RESET}")
    print(f"{color}├{border}┤{_RESET}")
    for line in lines:
        pad = " " * (width - _vlen(line) - 1)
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

def _ask(msg: str) -> str:
    """Optional follow-up question: EOF / Ctrl-C means 'no' instead of a traceback or exit,
    so the caller's exit status (e.g. 2 = push not confirmed) is preserved."""
    try:
        return input(msg).strip()
    except (EOFError, KeyboardInterrupt):
        print()
        return ""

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
        try:
            fh = logging.FileHandler(log_file, encoding="utf-8")
            fh.setLevel(logging.INFO)
            fh.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(name)s — %(message)s"))
            handlers.append(fh)
        except OSError as exc:
            print(f"  Warning: cannot write audit log {log_file}: {exc}", file=sys.stderr)
    syslog_host = _get("SYSLOG_HOST")
    if syslog_host:
        syslog_port  = _int("SYSLOG_PORT", 514)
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
                  f"{str(asset.purdue_level if asset.purdue_level is not None else '—'):<8} "
                  f"{asset.criticality or '—'}")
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


def _pick_packages(args, assigned: list) -> list:
    """Packages the quarantine block goes into: --packages, else ask (default: all assigned)."""
    names = [p for p, _ in assigned]
    if args.packages:
        wanted = names if args.packages.strip().lower() == "all" else [x.strip() for x in args.packages.split(",") if x.strip()]
        unknown = [w for w in wanted if w not in names]
        if unknown:
            _error(f"Unknown or unassigned policy package(s): {', '.join(unknown)}. "
                   f"Assigned packages: {', '.join(names) or 'none'}")
            sys.exit(1)
        return wanted
    if not sys.stdin.isatty():
        return names
    ans = _ask(f"  Insert the quarantine rules into which packages? [all] or numbers (e.g. 1,3): ").strip().lower()
    if ans in ("", "all", "a"):
        return names
    picked = []
    for part in ans.replace(" ", "").split(","):
        if part.isdigit() and 1 <= int(part) <= len(names):
            picked.append(names[int(part) - 1])
    if not picked:
        _error("No valid package selected.")
        sys.exit(1)
    return picked


def cmd_setup_fm(args) -> None:
    """Create the quarantine group and the policy block with both deny rules, and insert
    the block at the top of the selected policy packages (FMG mode)."""
    from lib.fortimanager import block_name
    group_name = _get("FMG_QUARANTINE_GROUP", "OT-Quarantine")
    print(f"\nConfiguring FortiManager for quarantine group {_c(group_name, _BOLD)}…\n")
    with _build_fmg_client() as fmg, fmg.workspace(_get("FMG_WORKSPACE", "auto")) as ws:
        existing = fmg.get_address_group(group_name)
        if existing:
            print(f"  {_c('✓', _GRN)} Address group {group_name!r} already exists.")
        else:
            fmg.create_address_group(group_name)
            print(f"  {_c('✓', _GRN)} Address group {group_name!r} created.")

        if getattr(args, "fm_setup", "policies") == "group":
            print("\n  Skipping policy creation (--fm-setup=group).")
            ws.commit()
            _ok("FortiManager group configured.")
            return

        assigned = [(p, scope) for p, scope in fmg._packages() if scope]
        if not assigned:
            print(f"  {_c('!', _YLW)} No policy package in ADOM '{fmg.adom}' is assigned to a FortiGate.")
            print("       Assign a package to your FortiGate(s) in FortiManager first (Installation Targets).")
            ws.commit()
            return

        res = fmg.ensure_quarantine_block(group_name)
        blk = block_name(group_name)
        print(f"  {_c('✓', _GRN)} Policy block {blk!r} {'created' if res['created'] else 'already exists'}"
              + (f" — added {', '.join(res['rules_added'])}" if res["rules_added"] else "") + ".")

        print(f"\n  Policy packages assigned to FortiGates in ADOM '{fmg.adom}':")
        for i, (pkg, scope) in enumerate(assigned, 1):
            devs = ", ".join(d if v == "root" else f"{d}/{v}" for d, v in scope)
            print(f"    {i}) {_c(pkg, _BOLD):<30}  →  {devs}")
        chosen = _pick_packages(args, assigned)

        print()
        legacy = {}
        for pkg in chosen:
            state = fmg.attach_block(pkg, group_name)
            text = {"attached": "inserted at the top", "present": "already at the top",
                    "moved": "moved to the top"}[state]
            print(f"  {_c('✓', _GRN)} {pkg}: quarantine rules {text}.")
            old = fmg.legacy_rules_in(pkg, group_name)
            if old:
                legacy[pkg] = old
        ws.commit()

    if legacy:
        print(f"\n  {_c('!', _YLW)} Older quarantine rules found directly in: "
              + ", ".join(f"{k} ({', '.join(v)})" for k, v in legacy.items()))
        print("       They are now redundant with the policy block — delete them in FortiManager when convenient.")
    print()
    print(f"  {_c('⚠', _YLW)}  Next step: install the selected packages to their FortiGates once in")
    print("     FortiManager, so the deny rules are active. After that the tool installs by itself.")
    print(f"     Check which firewalls get the quarantine with:  ot-quarantine --targets")
    _ok("FortiManager setup complete.")


def cmd_targets(args) -> None:
    """Show which FortiGates (and VDOMs) receive the quarantine, and their state."""
    from lib import actions
    group_name = _get("FMG_QUARANTINE_GROUP", "OT-Quarantine")
    with _build_fmg_client() as fmg:
        targets = actions.resolve_targets(fmg)
        how = "from FMG_TARGETS / FMG_DEVICE_NAME" if config.target_spec() else \
              f"found automatically: packages that contain the deny rules for {group_name!r}"
        print(f"\nQuarantine targets ({how}):\n")
        if not targets:
            print(f"  {_c('!', _YLW)} None. No policy package assigned to a FortiGate blocks {group_name!r}.")
            print("    Run:  ot-quarantine --setup-fm")
            return
        print(f"  {'FortiGate / VDOM':<34} {'Policy package':<28} State")
        print(f"  {'─'*34} {'─'*28} {'─'*40}")
        for t in targets:
            pending = fmg.device_pending_reason(t.device)
            empty = fmg.empty_package_reason(t.device, group_name, vdom=t.vdom, package=t.package)
            if empty and not empty.startswith("unknown"):
                state = _c("BLOCKED — package (nearly) empty", _RED)
            elif pending and not pending.startswith("unknown"):
                state = _c("other pending changes", _YLW)
            else:
                state = _c("ready", _GRN)
            print(f"  {t.label:<34} {t.package or '—':<28} {state}")
    print()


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
        with _build_fmg_client() as fmg, fmg.workspace(_get("FMG_WORKSPACE", "auto")):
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


def _sync_package(args, fmg) -> str:
    """The policy package FortiGate policies are imported into — never just 'the first one'."""
    if args.packages and "," not in args.packages and args.packages.lower() != "all":
        return args.packages.strip()
    spec = config.target_spec()
    if spec:
        return fmg.device_package(*spec[0]) or ""
    assigned = [p for p, scope in fmg._packages() if scope]
    return assigned[0] if len(assigned) == 1 else ""


def cmd_sync_from_fgt(args) -> None:
    """Read FortiGate address objects, groups, and policies → write into FortiManager ADOM."""
    print("\nSyncing FortiGate config → FortiManager…\n")

    fgt = _build_fgt_client()
    with _build_fmg_client() as fmg, fmg.workspace(_get("FMG_WORKSPACE", "auto")):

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
        pkg = _sync_package(args, fmg)
        if not pkg:
            print("       ! Skipping policies: choose the FortiGate's policy package with --packages <name>")
            print("         (it must be the package assigned to this FortiGate), then re-run --sync-from-fgt.")
        else:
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
    print(f"  {_c('⚠', _YLW)}  Next: ot-quarantine --setup-fm  (puts the quarantine rules on top of the package).\n")


def cmd_events(args) -> None:
    """Interactive event browser — pick a finding from the last N events."""
    limit = getattr(args, "limit", 20)
    print(f"\nFetching last {limit} policy findings…")
    ot = _build_ot_client()
    findings = ot.list_recent_findings(limit)
    if not findings:
        print("No recent findings. Try  ot-quarantine <FINDING_ID>  with a known ID.")
        sys.exit(0)

    # Pad before colouring: f-string width counts the invisible ANSI codes.
    _SEV_SHORT = {"CRITICAL": _c("CRIT   ", _BOLD, _RED), "HIGH": _c("HIGH   ", _RED),
                  "MEDIUM": _c("MED    ", _YLW), "LOW": _c("LOW    ", _CYN), "INFO": _c("INFO   ", _DIM)}

    print(f"\n  {'#':<4} {'Sev':<8} {'Status':<12} {'Title':<40} {'Source':<18} {'Last seen'}")
    print(f"  {'─'*4} {'─'*7} {'─'*11} {'─'*40} {'─'*18} {'─'*19}")
    for i, f in enumerate(findings, 1):
        sev    = _SEV_SHORT.get(str(f.get("severity","")).upper(), " " * 7)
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
            enriched = fmg.quarantine_members_with_ips(group_name)
            if not enriched:
                print(f"\n{_c('i', _YLW)} No devices currently in {group_name!r}.")
                return

            print(f"\n  {'#':<4} {'Object name':<35} {'IP'}")
            print(f"  {'─'*4} {'─'*35} {'─'*20}")
            for i, (name, host_ip) in enumerate(enriched, 1):
                print(f"  [{i:<2}] {name:<35} {host_ip or '— (not a /32 host)'}")
            print()

            while True:
                raw = _prompt(f"Select device to release (1-{len(enriched)}, q=quit)")
                if raw.lower() in ("q", "quit", ""):
                    sys.exit(0)
                try:
                    idx = int(raw) - 1
                    if 0 <= idx < len(enriched):
                        ip = enriched[idx][1]
                        if not ip:
                            ip = _prompt("Could not auto-detect IP. Enter IP address")
                        break
                except ValueError:
                    pass
                print(f"  Enter a number 1-{len(enriched)} or q.")

    _run_release(ip, group_name)


def _run_release(ip: str, group_name: str) -> None:
    try:
        ip = parse_ipv4(ip)
    except ValueError as exc:
        _error(str(exc)); sys.exit(1)
    print(f"\nReleasing {_c(ip, _BOLD, _YLW)} from group {_c(group_name, _BOLD)}…")
    if not _confirm(f"Remove {ip} from {group_name} and push the change?"):
        print("Aborted."); sys.exit(0)
    try:
        out = actions.release(ip, notify=_progress, actor=_actor())
    except actions.ActionError as exc:
        _error(str(exc)); sys.exit(1)
    out = _report(out)
    if not out.changed:
        return
    _offer_resolve_findings_for_ip(ip)
    if not out.enforced:
        sys.exit(2)


def _cmd_release_fgt(ip, group_name) -> None:
    if not ip:
        fgt = _build_fgt_client()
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

    _run_release(ip, group_name)


def cmd_quarantine(args) -> None:
    finding_id = args.finding_id

    if not finding_id:
        finding_id = cmd_events(args)
        if not finding_id:
            print("Aborted."); sys.exit(0)
    try:
        finding_id = validate_finding_id(finding_id)
    except ValueError as exc:
        _error(str(exc)); sys.exit(1)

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
            # Match on role, not asset id: placeholder/unknown assets may share an id.
            is_rec = bool(rec) and role == rec[1]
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

    # ── 6. Choose IP if multiple (IPv4 hosts only) ────────────────────────────
    usable = []
    for raw_ip in quarantine_asset.ip_addresses:
        try:
            usable.append(parse_ipv4(raw_ip))
        except ValueError:
            continue
    if len(usable) > 1:
        opts = [(u, "") for u in usable]
        idx = _choose(f"Select IP for {quarantine_asset.name}:", opts)
        ip = usable[idx]
    elif usable:
        ip = usable[0]
    elif quarantine_asset.ip_addresses:
        _error(f"Asset {quarantine_asset.name!r} has no usable IPv4 address "
               f"({', '.join(quarantine_asset.ip_addresses)})."); sys.exit(1)
    else:
        _error(f"Asset {quarantine_asset.name!r} has no IP address."); sys.exit(1)
    ip = _checked_ip(ip)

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
    _run_quarantine(ip, quarantine_asset.name, finding_id)


def _progress(msg: str) -> None:
    print(f"  {_c('⏳', _YLW)} {msg}", flush=True)


def _report(out: "actions.Outcome", interactive: bool = True) -> "actions.Outcome":
    """Print an Outcome honestly. If a push was held because of other pending changes,
    let an interactive operator decide whether to push anyway."""
    group = config.group_name()
    verb = "Quarantine" if out.action == "QUARANTINE" else "Release"
    if not out.changed:
        what = "already in" if out.status == "already_member" else "not in"
        print(f"\n{_c('ℹ', _YLW)} {out.ip} is {what} group {group!r} — no change needed.")
        return out

    if out.push == "held":
        print(f"\n  {_c('⚠', _YLW)}  {out.detail}")
        if interactive and _confirm("Push anyway, including those other changes?"):
            try:
                out = actions.push_now(out.action, out.ip, notify=_progress, actor=_actor())
            except actions.ActionError as exc:
                _error(str(exc))

    target = out.backend or "Firewall"
    lines = [f"IP address  : {_c(out.ip, _BOLD)}", f"Group       : {_c(group, _BOLD)}",
             f"Backend     : {target}" + (f" → {out.device}" if out.device else "")]
    if out.enforced:
        if out.push == "direct" and out.backend == "FortiManager":
            lines.append("Push        : only the quarantine objects, directly to the FortiGate")
        elif out.detail:
            lines.append(f"Push        : {out.detail}")
        _box(f"{verb} Applied", lines, _GRN if out.action == "QUARANTINE" else _YLW)
    else:
        lines.append(f"Status      : {out.detail or 'not confirmed on the firewall'}")
        _box(f"{verb} staged — NOT yet active on the firewall", lines, _RED)
    return out


def _run_quarantine(ip: str, asset_name: str, finding_id: str) -> None:
    print(f"Applying quarantine via {'FortiManager' if _get_mode() == 'fmg' else 'FortiGate'}…")
    try:
        out = actions.quarantine(ip, asset_name, finding_id, notify=_progress, actor=_actor())
    except actions.ActionError as exc:
        _error(str(exc)); sys.exit(1)
    out = _report(out)
    if not out.changed:
        return
    _offer_resolve_finding(finding_id)
    if not out.enforced:
        sys.exit(2)


def _offer_resolve_finding(finding_id: str, comment: str | None = None) -> None:
    if not finding_id:
        return
    print()
    ans = _ask("  Resolve this finding in Tenable OT Security? [y/N] ").lower()
    if ans not in ("y", "yes"):
        return
    if comment is None:
        comment = _ask("  Comment (optional, press Enter to skip): ") or None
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
    ans = _ask("  Resolve these findings in Tenable OT Security? [y/N] ").lower()
    if ans not in ("y", "yes"):
        return
    comment = _ask("  Comment (optional, press Enter to skip): ") or None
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


# ── Watch mode & approvals ────────────────────────────────────────────────────

def _store() -> "watch.StateStore":
    return watch.StateStore(watch.state_path())


def _service_logging() -> None:
    # A long-running service also logs to stderr so `docker logs ot-quarantine` shows activity.
    logging.disable(logging.NOTSET)
    root = logging.getLogger()
    if not any(type(h) is logging.StreamHandler for h in root.handlers):
        sh = logging.StreamHandler()
        sh.setLevel(logging.INFO)
        sh.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(message)s"))
        root.addHandler(sh)
        root.setLevel(min(root.level or logging.INFO, logging.INFO))


def cmd_watch(args, service: bool = False, syslog_only: bool = False) -> None:
    """Run the watcher (--watch), the syslog trigger (--syslog), or whatever is enabled as
    the container service (--service: WATCH_ENABLED and/or OT_SYSLOG_ENABLED)."""
    import threading
    from lib import syslog_trigger
    stop = threading.Event()
    watch.install_signal_handlers(stop)
    _service_logging()
    use_watch = (not syslog_only) and (not service or _bool("WATCH_ENABLED"))
    use_syslog = syslog_only or (service and _bool("OT_SYSLOG_ENABLED"))
    if service and not (use_watch or use_syslog):
        print("ot-quarantine ready (watch mode and syslog trigger disabled — set WATCH_ENABLED=true "
              "or OT_SYSLOG_ENABLED=true to enable).", flush=True)
        stop.wait()             # idle until docker stop; operators use docker exec
        return
    if not _get_mode():
        _error("No quarantine backend configured. Set FMG_URL or FGT_URL."); sys.exit(1)
    settings = watch.Settings.from_env()
    watcher = watch.Watcher(settings, _store())
    threads = []
    if use_syslog:
        trig = syslog_trigger.SyslogTrigger(syslog_trigger.TriggerSettings.from_env(), watcher)
        ports = ", ".join(f"{p} ({'approval' if m == 'approve' else 'auto-quarantine'})" for p, m in trig.s.ports)
        print(f"Syslog trigger: listening on {ports}, accepting {', '.join(trig.s.allowed)}", flush=True)

        def _run_trigger():
            try:
                trig.serve(stop)
            except Exception as exc:
                _error(f"Syslog trigger stopped: {exc}")
                stop.set()
        t = threading.Thread(target=_run_trigger, name="syslog", daemon=True)
        t.start()
        threads.append(t)
    if use_watch:
        print(f"Watching Tenable OT Security every {settings.interval}s "
              f"(mode={settings.mode}, min severity={settings.min_severity}, state={watch.state_path()})",
              flush=True)

        def _show(summary: dict) -> None:
            if args.once or args.verbose or summary.get("new") or summary.get("baseline") is not None:
                print("  " + "  ".join(f"{k}={v}" for k, v in summary.items()), flush=True)
        try:
            watcher.run(stop, once=args.once, on_cycle=_show)
        except Exception as exc:
            _error(str(exc)); stop.set(); sys.exit(1)
        if args.once:
            stop.set()
    else:
        stop.wait()
    for t in threads:
        t.join(timeout=5)


def cmd_setup_ot_syslog(args) -> None:
    """Create the tool's syslog servers in Tenable OT (approval + auto-quarantine ports).
    The administrator then adds one of them as an action to each policy to automate."""
    from lib import provision, syslog_trigger
    ts = syslog_trigger.TriggerSettings.from_env()
    if not ts.ports:
        _error("No syslog port configured (OT_SYSLOG_APPROVE_PORT / OT_SYSLOG_AUTO_PORT)."); sys.exit(1)
    ot = _build_ot_client()
    address = _get("OT_SYSLOG_ADVERTISE") or provision.local_ip_towards(_get("OT_URL"))
    tls = bool(ts.tls_cert)
    ca_pem = ""
    if tls:
        # Tenable OT verifies the tool's certificate against this CA. For the self-signed
        # certificate the installer creates, the certificate is its own CA.
        ca_file = _get("OT_SYSLOG_TLS_CA") or ts.tls_cert
        try:
            ca_pem = Path(ca_file).read_text(encoding="ascii")
        except OSError as exc:
            _error(f"Cannot read the CA certificate {ca_file!r} for Tenable OT: {exc}"); sys.exit(1)
        if "BEGIN CERTIFICATE" not in ca_pem:
            _error(f"{ca_file!r} is not a PEM certificate."); sys.exit(1)
    else:
        print(f"  {_c('!', _YLW)} Syslog is not encrypted (OT_SYSLOG_TLS_CERT not set) — events cross the network in clear text.")
    print(f"\nCreating syslog servers in Tenable OT that point to this host ({_c(address, _BOLD)})…\n")
    labels = {"approve": "approval", "auto": "auto-quarantine"}
    for port, mode in ts.ports:
        name = f"ot-fortiquarantine ({labels[mode]})"
        try:
            server, state = ot.ensure_syslog_server(name, address, port, tls=tls, ca_cert=ca_pem)
        except TenableOTError as exc:
            _error(f"Could not create {name!r}: {exc}"); sys.exit(1)
        print(f"  {_c('✓', _GRN)} {name:<38} TCP {address}:{port}{' TLS' if tls else ''}  ({state})")
        if args.test:
            try:
                ot.test_syslog_server(server["id"])
                print(f"      test message sent — check: docker logs ot-quarantine | grep SYSLOG")
            except TenableOTError as exc:
                print(f"      {_c('!', _YLW)} test failed: {exc}")
    print(f"""
  Next step, per policy in Tenable OT (Policies → edit → Actions → Syslog):
    • 'ot-fortiquarantine (approval)'         → violations wait for: ot-quarantine --approve <ID>
    • 'ot-fortiquarantine (auto-quarantine)'  → violations are quarantined automatically
  Policies without one of these actions are not touched by the tool.
""")
    if not _bool("OT_SYSLOG_ENABLED"):
        print(f"  {_c('!', _YLW)} OT_SYSLOG_ENABLED is not true — enable it in config.env and restart the container.")
    _ok("Tenable OT syslog servers configured.")


def cmd_pending(args) -> None:
    items = watch.list_pending(_store(), include_decided=args.all)
    if not items:
        print("No pending quarantine approvals." if not args.all else "No entries.")
        return
    import datetime as _dt
    print(f"\n  {'ID':<8} {'Status':<10} {'Severity':<9} {'IP':<16} {'Asset':<24} {'Policy':<34} {'Created'}")
    print(f"  {'─'*8} {'─'*10} {'─'*9} {'─'*16} {'─'*24} {'─'*34} {'─'*16}")
    for p in items:
        created = _dt.datetime.fromtimestamp(p.get("created", 0)).strftime("%Y-%m-%d %H:%M")
        print(f"  {p['id']:<8} {p.get('status',''):<10} {str(p.get('severity') or ''):<9} {p['ip']:<16} "
              f"{str(p.get('asset') or '')[:23]:<24} {str(p.get('policy') or '')[:33]:<34} {created}")
        if p.get("note"):
            print(f"  {'':<8} {_c('note: ' + p['note'], _DIM)}")
    print(f"\n  Approve: ot-quarantine --approve <ID>     Reject: ot-quarantine --reject <ID> [--reason TEXT]\n")


def cmd_approve(args) -> None:
    store = _store()
    try:
        p = watch.get_pending(store, args.approve)
    except watch.ApprovalError as exc:
        _error(str(exc)); sys.exit(1)
    _box(f"Approve quarantine {p['id']}", [
        f"Asset    : {_c(str(p.get('asset')), _BOLD)}  ({p.get('role')})",
        f"IP       : {_c(p['ip'], _BOLD, _RED)}",
        f"Finding  : {p.get('policy')}  [{p.get('severity')}]",
        f"Why      : {p.get('reasoning', '')}",
    ] + ([f"Note     : {p['note']}"] if p.get("note") else []), _YLW)
    if not args.yes and not _confirm(f"Quarantine {p['ip']} now?"):
        print("Aborted — still pending."); sys.exit(0)
    try:
        out = watch.approve(store, p["id"], _actor(), notify_progress=_progress)
    except (watch.ApprovalError, actions.ActionError) as exc:
        _error(str(exc)); sys.exit(1)
    out = _report(out, interactive=not args.yes)
    if out.changed and not out.enforced:
        sys.exit(2)


def cmd_reject(args) -> None:
    try:
        p = watch.reject(_store(), args.reject, _actor(), args.reason or "")
    except watch.ApprovalError as exc:
        _error(str(exc)); sys.exit(1)
    _ok(f"Rejected {p['id']} — {p['ip']} will not be quarantined for this finding.")


# ── API account provisioning (used by the installer) ──────────────────────────

def cmd_provision(args) -> None:
    """Create the least-privilege API user. Reads key=value lines from stdin:
    url, username, password, adom (fmg), vdom (fgt), user, trusted_host (optional).
    Writes OTQ_* key=value lines to stdout; progress and errors go to stderr.
    The admin password is used for this one login only and never written anywhere."""
    from lib import provision
    params = {}
    for raw in sys.stdin.read().lstrip("﻿").splitlines():   # BOM: e.g. piped from PowerShell
        key, sep, val = raw.partition("=")
        if sep:
            params[key.strip()] = val.rstrip("\r")
    url = params.get("url", "").rstrip("/")
    user = params.get("user") or provision.DEFAULT_USER

    def fail(msg: str) -> None:
        print(f"OTQ_ERROR={msg.splitlines()[0] if msg else 'unknown error'}")
        print(f"Error: {msg}", file=sys.stderr)
        sys.exit(1)

    if not (url and params.get("username") and params.get("password")):
        fail("url, username and password are required on stdin")
    try:
        trusted = params.get("trusted_host") or provision.local_ip_towards(url)
        trusted = str(ipaddress.IPv4Address(trusted.strip()))
    except (OSError, ValueError, provision.ProvisionError) as exc:
        fail(f"could not determine this host's IP towards {url}: {exc}")
    tls = {"verify_tls": _bool("TLS_VERIFY"), "ca_file": _get("TLS_CA_FILE")}
    try:
        if args.provision == "fmg":
            with FortiManagerClient(url, params["username"], params["password"],
                                    adom=params.get("adom") or "root", **tls) as fmg:
                res = provision.provision_fmg(fmg, trusted, user=user)
        else:
            fgt = FortiGateClient(url, params["username"], params["password"], **tls)
            res = provision.provision_fgt(fgt, trusted, user=user, vdom=params.get("vdom") or "root")
    except (FortiManagerError, FortiGateError, provision.ProvisionError) as exc:
        fail(str(exc))
    for line in res.as_lines():
        print(line)


# ── Client factories ──────────────────────────────────────────────────────────

def _build(factory):
    try:
        return factory()
    except config.ConfigError as exc:
        _error(str(exc)); sys.exit(1)


def _build_ot_client() -> TenableOTClient:
    return _build(config.build_ot)


def _build_fmg_client() -> FortiManagerClient:
    return _build(config.build_fmg)


def _build_fgt_client() -> FortiGateClient:
    return _build(config.build_fgt)


# ── Entry point ───────────────────────────────────────────────────────────────

def main() -> None:
    parser = argparse.ArgumentParser(
        prog="ot-quarantine",
        description=(
            "Quarantine an OT asset via Tenable OT Security → Fortinet\n\n"
            "  ot-quarantine                    # browse recent events\n"
            "  ot-quarantine <FINDING_ID>       # quarantine by finding ID\n"
            "  ot-quarantine --release [IP]     # remove IP from quarantine\n"
            "  ot-quarantine --setup-fm         # (FMG mode) create group + quarantine rules\n"
            "  ot-quarantine --targets          # (FMG mode) which firewalls get the quarantine\n"
            "  ot-quarantine --setup-fw         # (FGT mode) create address group\n"
            "  ot-quarantine --pending          # quarantines waiting for approval (watch mode)\n"
            "  ot-quarantine --approve <ID>     # approve one; --reject <ID> to decline\n"
            "  ot-quarantine --watch [--once]   # run the watcher in the foreground\n"
            "  ot-quarantine --setup-ot-syslog  # create the tool's syslog servers in Tenable OT\n"
            "  ot-quarantine --syslog           # run the syslog trigger in the foreground\n"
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
    parser.add_argument("--packages", metavar="LIST",
                        help="With --setup-fm: policy packages for the quarantine rules ('all' or a,b,c)")
    parser.add_argument("--targets", action="store_true",
                        help="(FortiManager mode) Show which FortiGates/VDOMs get the quarantine")
    parser.add_argument("--setup-fw", action="store_true",
                        help="(FortiGate mode) Create quarantine address group on the firewall")
    parser.add_argument("--sync-from-fgt", action="store_true",
                        help="(FMG mode) Import FortiGate address objects, groups, and policies into FortiManager")
    parser.add_argument("--watch", action="store_true",
                        help="Poll OT Security and quarantine/queue findings per WATCH_* settings")
    parser.add_argument("--syslog", action="store_true",
                        help="Run the syslog trigger (Tenable OT pushes policy events) in the foreground")
    parser.add_argument("--setup-ot-syslog", action="store_true",
                        help="Create the tool's syslog servers in Tenable OT (approval / auto-quarantine)")
    parser.add_argument("--test", action="store_true",
                        help="With --setup-ot-syslog: let Tenable OT send a test message")
    parser.add_argument("--once", action="store_true",
                        help="With --watch: run a single polling cycle and exit")
    parser.add_argument("--service", action="store_true",
                        help="Container entrypoint: run the watcher / syslog trigger if enabled, else idle")
    parser.add_argument("--pending", action="store_true",
                        help="List quarantines waiting for approval")
    parser.add_argument("--all", action="store_true",
                        help="With --pending: include approved/rejected/expired entries")
    parser.add_argument("--approve", metavar="ID", help="Approve a pending quarantine")
    parser.add_argument("--reject", metavar="ID", help="Reject a pending quarantine")
    parser.add_argument("--reason", metavar="TEXT", help="With --reject: reason for the audit log")
    parser.add_argument("-y", "--yes", action="store_true",
                        help="With --approve: do not ask for confirmation")
    parser.add_argument("--provision", choices=["fmg", "fgt"], help=argparse.SUPPRESS)
    parser.add_argument("--config", metavar="FILE",
                        help="Path to .env config file (default: .env in script directory)")
    from lib import __version__
    parser.add_argument("--version", action="version", version=f"ot-fortiquarantine {__version__}")
    parser.add_argument("-v", "--verbose", action="store_true",
                        help="Enable debug logging to stderr")

    args = parser.parse_args()

    if args.config:
        _load_dotenv(Path(args.config))

    _setup_logging(_get("LOG_FILE"), args.verbose)

    if args.provision:
        cmd_provision(args)
    elif args.service:
        cmd_watch(args, service=True)
    elif args.syslog:
        cmd_watch(args, syslog_only=True)
    elif args.setup_ot_syslog:
        cmd_setup_ot_syslog(args)
    elif args.watch:
        cmd_watch(args)
    elif args.pending:
        cmd_pending(args)
    elif args.approve:
        cmd_approve(args)
    elif args.reject:
        cmd_reject(args)
    elif args.list_sites:
        cmd_list_sites(args)
    elif args.setup_fm:
        cmd_setup_fm(args)
    elif args.targets:
        cmd_targets(args)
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
