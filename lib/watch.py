"""Watch mode: poll Tenable OT Security and quarantine with human approval.

Every WATCH_INTERVAL seconds the watcher fetches the newest Active/Resurfaced policy
findings. Each finding is evaluated once:

  * below WATCH_MIN_SEVERITY or not matching WATCH_POLICIES  → ignored
  * target = the recommended asset of the finding (same logic as the CLI)
  * protected IPs (PROTECTED_IPS + management IPs)          → never acted on, notified
  * WATCH_MODE=notify   → notification only
  * WATCH_MODE=approve  → pending approval (default) — operator runs
                          `ot-quarantine --approve <ID>` or `--reject <ID>`
                          Findings whose policy matches WATCH_AUTO_POLICIES are quarantined
                          automatically instead.
  * WATCH_MODE=auto     → quarantined automatically

Automatic quarantine is never used for assets whose criticality is listed in
WATCH_NEVER_AUTO_CRITICALITY (default: High) and is capped at WATCH_AUTO_MAX_PER_HOUR
(default 3) — beyond that, findings fall back to approval. This keeps a misconfigured
rule or a noisy policy from isolating half a plant.

A finding (policy violation) is evaluated once per activation: it stays active until
someone resolves it, however many raw events it collects. If it resurfaces after being
resolved, that is a new activation and it is evaluated again (activation_key).

On first start the existing findings are recorded as a baseline and not acted on
(set WATCH_INCLUDE_EXISTING=true to evaluate them too).
State lives in WATCH_STATE_FILE (JSON) next to the audit log.
"""
from __future__ import annotations
import contextlib
import hashlib
import json
import logging
import os
import signal
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Optional

from . import actions, config, notify
from .netutil import parse_ipv4, protected_reason
from .tenable_ot import TenableOTError

log = logging.getLogger("ot-quarantine")

SEVERITIES = ["info", "low", "medium", "high", "critical"]
_KEEP_HISTORY = 500
_KEEP_SEEN_DAYS = 30


# ── Settings ──────────────────────────────────────────────────────────────────

@dataclass
class Settings:
    interval: int = 60
    mode: str = "approve"                       # approve | auto | notify
    min_severity: str = "high"
    policies: tuple = ()                        # substrings; empty = all
    auto_policies: tuple = ()
    never_auto_criticality: tuple = ("high",)
    auto_max_per_hour: int = 3
    pending_hours: int = 24
    include_existing: bool = False
    fetch_limit: int = 100

    @classmethod
    def from_env(cls) -> "Settings":
        mode = config.get("WATCH_MODE", "approve").lower()
        if mode not in ("approve", "auto", "notify"):
            log.warning("WATCH_MODE=%r is not valid — using 'approve'.", mode)
            mode = "approve"
        sev = config.get("WATCH_MIN_SEVERITY", "high").lower()
        if sev not in SEVERITIES:
            log.warning("WATCH_MIN_SEVERITY=%r is not valid — using 'high'.", sev)
            sev = "high"
        crit = config.get("WATCH_NEVER_AUTO_CRITICALITY", "High")
        return cls(
            interval=max(15, config.number("WATCH_INTERVAL", 60)),
            mode=mode,
            min_severity=sev,
            policies=tuple(p.lower() for p in config.csv("WATCH_POLICIES")),
            auto_policies=tuple(p.lower() for p in config.csv("WATCH_AUTO_POLICIES")),
            never_auto_criticality=tuple(c.strip().lower() for c in crit.split(",") if c.strip()),
            auto_max_per_hour=max(0, config.number("WATCH_AUTO_MAX_PER_HOUR", 3)),
            pending_hours=max(1, config.number("WATCH_PENDING_HOURS", 24)),
            include_existing=config.flag("WATCH_INCLUDE_EXISTING"),
            fetch_limit=config.number("WATCH_FETCH_LIMIT", 100),
        )


def state_path() -> Path:
    explicit = config.get("WATCH_STATE_FILE")
    if explicit:
        return Path(explicit)
    log_file = config.get("LOG_FILE")
    base = Path(log_file).parent if log_file else Path(".")
    return base / "watch-state.json"


# ── State store (JSON file + lock file; shared by watcher and --approve) ──────

def _empty_state() -> dict:
    return {"version": 1, "baseline_done": False, "seen": {}, "pending": {}, "history": [], "auto_log": []}


class StateStore:
    def __init__(self, path: Path, lock_timeout: float = 20.0):
        self.path = Path(path)
        self.lock_path = self.path.with_name(self.path.name + ".lock")
        self.lock_timeout = lock_timeout

    def _acquire(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        deadline = time.time() + self.lock_timeout
        while True:
            try:
                fd = os.open(str(self.lock_path), os.O_CREAT | os.O_EXCL | os.O_WRONLY)
                os.write(fd, str(os.getpid()).encode())
                os.close(fd)
                return
            except FileExistsError:
                try:
                    if time.time() - self.lock_path.stat().st_mtime > 60:   # stale lock
                        self.lock_path.unlink()
                        continue
                except FileNotFoundError:
                    continue
                if time.time() > deadline:
                    raise TimeoutError(f"State file {self.path} is locked by another process.")
                time.sleep(0.2)

    def _release(self) -> None:
        with contextlib.suppress(FileNotFoundError):
            self.lock_path.unlink()

    def load(self) -> dict:
        try:
            with open(self.path, encoding="utf-8") as f:
                data = json.load(f)
        except FileNotFoundError:
            return _empty_state()
        except (OSError, ValueError) as exc:
            # Never silently start over: a lost state would re-alert or forget approvals.
            raise RuntimeError(f"Cannot read watch state {self.path}: {exc}") from exc
        state = _empty_state()
        state.update(data if isinstance(data, dict) else {})
        return state

    def _save(self, state: dict) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_name(self.path.name + ".tmp")
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(state, f, indent=1, sort_keys=True)
        os.replace(tmp, self.path)

    @contextlib.contextmanager
    def transaction(self):
        self._acquire()
        try:
            state = self.load()
            yield state
            self._save(state)
        finally:
            self._release()


# ── Rules ─────────────────────────────────────────────────────────────────────

def severity_rank(sev) -> int:
    s = str(sev or "").lower()
    return SEVERITIES.index(s) if s in SEVERITIES else -1


def _short_id(finding_id: str, taken) -> str:
    base = hashlib.sha1(finding_id.encode()).hexdigest()
    for n in range(6, len(base)):
        if base[:n] not in taken:
            return base[:n]
    return base


def activation_key(finding: dict) -> str:
    """Identifies one activation of a policy finding. The finding ID survives resolve and
    resurface; 'resolvedOn' changes with every resolve, so a resurfaced finding gets a new key."""
    return f"{finding.get('id')}@{finding.get('resolvedOn') or 'never-resolved'}"


def _matches(title: str, patterns: tuple) -> bool:
    t = (title or "").lower()
    return any(p in t for p in patterns)


@dataclass
class Target:
    ip: str
    asset: str
    role: str
    reasoning: str
    criticality: str


def pick_target(finding) -> tuple[Optional[Target], str]:
    """Return (target, '') or (None, reason it was skipped)."""
    rec = finding.recommended_asset()
    if not rec:
        return None, "no asset or IP in the finding"
    asset, role, reasoning = rec
    for raw in asset.ip_addresses:
        try:
            ip = parse_ipv4(raw)
        except ValueError:
            continue
        return Target(ip, asset.name or ip, role, reasoning, (asset.criticality or "")), ""
    return None, f"recommended asset {asset.name!r} has no usable IPv4 address"


# ── Watcher ───────────────────────────────────────────────────────────────────

class Watcher:
    def __init__(self, settings: Settings, store: StateStore,
                 ot_factory: Callable = None, now: Callable[[], float] = time.time):
        self.s = settings
        self.store = store
        self.ot_factory = ot_factory or config.build_ot
        self.now = now
        self._failures = 0
        self._retries: dict = {}

    # one polling cycle ------------------------------------------------------
    def cycle(self) -> dict:
        ot = self.ot_factory()
        findings = ot.list_findings_for_watch(self.s.fetch_limit)
        now = self.now()
        summary = {"fetched": len(findings), "new": 0, "pending": 0, "auto": 0, "notified": 0, "skipped": 0}

        with self.store.transaction() as st:
            self._expire(st, now)
            if not st["baseline_done"] and not self.s.include_existing:
                for f in findings:
                    st["seen"][activation_key(f)] = now
                st["baseline_done"] = True
                log.info("WATCH: baseline recorded (%d existing findings will not be acted on).", len(findings))
                summary["baseline"] = len(findings)
                return summary
            st["baseline_done"] = True
            new = [f for f in findings if f.get("id") and activation_key(f) not in st["seen"]
                   and f["id"] not in st["seen"]]          # bare ID: state written by older versions
            for f in new:
                st["seen"][activation_key(f)] = now
            self._prune(st, now)
        summary["new"] = len(new)

        for f in new:
            try:
                outcome = self._evaluate(ot, f)
                self._retries.pop(f["id"], None)
            except Exception as exc:                      # one bad finding must not stop the loop
                n = self._retries.get(f["id"], 0) + 1
                self._retries[f["id"]] = n
                log.error("WATCH: evaluating finding %s failed (attempt %d): %s", f.get("id"), n, exc)
                if n < 3:                                 # transient error: try again next cycle
                    with self.store.transaction() as st:
                        st["seen"].pop(activation_key(f), None)
                outcome = "skipped"
            summary[outcome] = summary.get(outcome, 0) + 1
        return summary

    def _evaluate(self, ot, f: dict, mode: str = "", source: str = "watch") -> str:
        """Decide what to do with one active finding.

        mode overrides WATCH_MODE (the syslog trigger passes the mode of the port the event
        arrived on). Findings from the syslog trigger skip the WATCH_POLICIES / severity
        filters: the administrator chose them by attaching the tool to the policy.
        """
        fid, title, sev = f["id"], f.get("policyTitle") or "", f.get("severity")
        mode = mode or self.s.mode
        if source == "watch":
            if severity_rank(sev) < severity_rank(self.s.min_severity):
                return "skipped"
            if self.s.policies and not _matches(title, self.s.policies):
                return "skipped"

        finding = ot.get_finding(fid)
        target, why = pick_target(finding)
        event = {"finding": fid, "policy": title, "severity": sev, "source": source}
        if not target:
            log.info("WATCH: finding=%s skipped: %s", fid, why)
            notify.send(f"Finding needs manual review: {title}",
                        f"{title} (severity {sev}) — {why}.\nFinding ID: {fid}", event)
            return "notified"
        event.update(ip=target.ip, asset=target.asset, role=target.role)

        reason = protected_reason(target.ip, config.management_urls(), config.get("PROTECTED_IPS"))
        if reason:
            notify.send(f"Protected asset involved: {target.asset} ({target.ip})",
                        f"{title} (severity {sev}). Not quarantined: {reason}.\nFinding ID: {fid}", event)
            self._history(event, "protected", reason)
            return "notified"

        if mode == "notify":
            notify.send(f"OT finding: {title}",
                        f"{target.asset} ({target.ip}), {target.role} — severity {sev}.\n"
                        f"Quarantine manually: ot-quarantine {fid}", event)
            self._history(event, "notified", "")
            return "notified"

        want_auto = mode == "auto" or (source == "watch" and _matches(title, self.s.auto_policies))
        blocker = self._auto_blocker(target) if want_auto else ""
        if want_auto and not blocker:
            return self._auto_quarantine(fid, title, sev, target, event)
        return self._add_pending(fid, title, sev, target, event, note=blocker)

    def _auto_blocker(self, target: Target) -> str:
        if target.criticality.lower() in self.s.never_auto_criticality:
            return f"asset criticality is {target.criticality} — automatic quarantine not allowed"
        if self.s.auto_max_per_hour == 0:
            return "automatic quarantine disabled (WATCH_AUTO_MAX_PER_HOUR=0)"
        now = self.now()
        with self.store.transaction() as st:
            recent = [t for t in st["auto_log"] if now - t < 3600]
            st["auto_log"] = recent
            if len(recent) >= self.s.auto_max_per_hour:
                return (f"rate limit reached ({len(recent)} automatic quarantines in the last hour) — "
                        f"needs approval")
            st["auto_log"].append(now)
        return ""

    def _auto_quarantine(self, fid, title, sev, target: Target, event: dict) -> str:
        try:
            out = actions.quarantine(target.ip, target.asset, fid, actor=f"{event.get('source', 'watch')}:auto")
        except actions.ActionError as exc:
            notify.send(f"AUTO-QUARANTINE FAILED: {target.asset} ({target.ip})",
                        f"{title} (severity {sev}).\nError: {exc}\nFinding ID: {fid}", event)
            self._history(event, "failed", str(exc))
            return "auto"
        status = _outcome_text(out)
        notify.send(f"Auto-quarantine {status}: {target.asset} ({target.ip})",
                    f"{title} (severity {sev}).\n{out.detail}\nRelease with: ot-quarantine --release {target.ip}\n"
                    f"Finding ID: {fid}", {**event, "result": status, "push": out.push})
        self._history(event, f"auto:{status}", out.detail)
        return "auto"

    def _add_pending(self, fid, title, sev, target: Target, event: dict, note: str = "") -> str:
        now = self.now()
        with self.store.transaction() as st:
            pid = _short_id(fid, st["pending"])
            st["pending"][pid] = {
                "id": pid, "finding_id": fid, "policy": title, "severity": sev,
                "ip": target.ip, "asset": target.asset, "role": target.role,
                "reasoning": target.reasoning, "criticality": target.criticality,
                "note": note, "created": now, "status": "pending",
            }
        notify.send(f"Approval needed: quarantine {target.asset} ({target.ip})?",
                    f"{title} (severity {sev}), {target.role}.\n{target.reasoning}\n"
                    + (f"Note: {note}\n" if note else "")
                    + f"Approve: ot-quarantine --approve {pid}\nReject:  ot-quarantine --reject {pid}\n"
                    f"Expires in {self.s.pending_hours}h.", {**event, "pending_id": pid})
        return "pending"

    def _expire(self, st: dict, now: float) -> None:
        ttl = self.s.pending_hours * 3600
        for p in st["pending"].values():
            if p.get("status") == "pending" and now - p.get("created", now) > ttl:
                p["status"] = "expired"
                p["decided_at"] = now
                log.info("WATCH: pending %s for %s expired without a decision.", p["id"], p.get("ip"))

    def _prune(self, st: dict, now: float) -> None:
        cutoff = now - _KEEP_SEEN_DAYS * 86400
        st["seen"] = {k: v for k, v in st["seen"].items() if v >= cutoff}
        st["pending"] = {k: v for k, v in st["pending"].items()
                         if v.get("status") in ("pending", "approving") or v.get("decided_at", now) >= cutoff}

    def _history(self, event: dict, result: str, detail: str) -> None:
        with self.store.transaction() as st:
            st["history"].append({**event, "result": result, "detail": detail, "at": self.now()})
            st["history"] = st["history"][-_KEEP_HISTORY:]

    # service loop -----------------------------------------------------------
    def run(self, stop: threading.Event, once: bool = False, on_cycle: Callable[[dict], None] = None) -> None:
        log.info("WATCH: started (mode=%s, min_severity=%s, interval=%ss).",
                 self.s.mode, self.s.min_severity, self.s.interval)
        while not stop.is_set():
            try:
                summary = self.cycle()
                if self._failures >= 5:
                    notify.send("Watcher recovered", "Tenable OT Security is reachable again.", {})
                self._failures = 0
                if on_cycle:
                    on_cycle(summary)
            except (TenableOTError, config.ConfigError, OSError, RuntimeError, TimeoutError) as exc:
                self._failures += 1
                log.error("WATCH: cycle failed (%d in a row): %s", self._failures, exc)
                if self._failures == 5:
                    notify.send("Watcher cannot poll Tenable OT Security",
                                f"5 consecutive polling failures. Last error: {exc}", {})
                if once:
                    raise
            if once:
                return
            stop.wait(self.s.interval)
        log.info("WATCH: stopped.")


def _outcome_text(out: "actions.Outcome") -> str:
    if not out.changed:
        return "no change (already quarantined)"
    if out.enforced:
        return "applied"
    if out.push == "held":
        return "staged, push held"
    return "staged, NOT enforced"


# ── Approvals ─────────────────────────────────────────────────────────────────

class ApprovalError(Exception):
    pass


def list_pending(store: StateStore, include_decided: bool = False) -> list[dict]:
    st = store.load()
    items = list(st["pending"].values())
    if not include_decided:
        items = [p for p in items if p.get("status") == "pending"]
    return sorted(items, key=lambda p: p.get("created", 0))


def get_pending(store: StateStore, pid: str) -> dict:
    p = store.load()["pending"].get(pid)
    if not p:
        raise ApprovalError(f"No pending quarantine with ID {pid!r}. See: ot-quarantine --pending")
    return p


def approve(store: StateStore, pid: str, actor: str, *, push_anyway: bool = False,
            notify_progress=None) -> "actions.Outcome":
    with store.transaction() as st:
        p = st["pending"].get(pid)
        if not p:
            raise ApprovalError(f"No pending quarantine with ID {pid!r}.")
        if p["status"] != "pending":
            raise ApprovalError(f"{pid} is already {p['status']}.")
        p["status"] = "approving"
        p["decided_by"] = actor
    try:
        out = actions.quarantine(p["ip"], p.get("asset", ""), p.get("finding_id", ""),
                                 push_anyway=push_anyway, notify=notify_progress, actor=f"approve:{actor}")
    except actions.ActionError as exc:
        _finish(store, pid, "failed", str(exc))
        notify.send(f"Approved quarantine FAILED: {p.get('asset')} ({p['ip']})", str(exc),
                    {"pending_id": pid, "ip": p["ip"], "by": actor})
        raise
    status = _outcome_text(out)
    _finish(store, pid, "approved", f"{status}: {out.detail}")
    notify.send(f"Quarantine approved by {actor}: {p.get('asset')} ({p['ip']}) — {status}",
                out.detail or "", {"pending_id": pid, "ip": p["ip"], "by": actor, "push": out.push})
    return out


def reject(store: StateStore, pid: str, actor: str, reason: str = "") -> dict:
    with store.transaction() as st:
        p = st["pending"].get(pid)
        if not p:
            raise ApprovalError(f"No pending quarantine with ID {pid!r}.")
        if p["status"] != "pending":
            raise ApprovalError(f"{pid} is already {p['status']}.")
        p.update(status="rejected", decided_by=actor, decided_at=time.time(), detail=reason)
    log.info("WATCH: pending %s (%s) rejected by %s: %s", pid, p["ip"], actor, reason)
    notify.send(f"Quarantine rejected by {actor}: {p.get('asset')} ({p['ip']})", reason or "",
                {"pending_id": pid, "ip": p["ip"], "by": actor})
    return p


def _finish(store: StateStore, pid: str, status: str, detail: str) -> None:
    with store.transaction() as st:
        p = st["pending"].get(pid)
        if p:
            p.update(status=status, decided_at=time.time(), detail=detail)


# ── Service entry point ───────────────────────────────────────────────────────

def install_signal_handlers(stop: threading.Event) -> None:
    """docker stop sends SIGTERM; as PID 1 Python would ignore it without a handler."""
    def _handler(signum, _frame):
        log.info("WATCH: signal %s received, stopping…", signum)
        stop.set()
    for sig in (signal.SIGTERM, signal.SIGINT):
        with contextlib.suppress(ValueError, OSError, AttributeError):
            signal.signal(sig, _handler)
