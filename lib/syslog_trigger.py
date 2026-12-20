"""Syslog trigger: Tenable OT Security pushes policy events to the tool.

The administrator decides per policy in Tenable OT whether it is automated, by adding one
of the tool's syslog servers as an action of that policy:

  OT_SYSLOG_APPROVE_PORT (default 5514)  matching policy violations wait for approval
                                         (ot-quarantine --pending / --approve / --reject)
  OT_SYSLOG_AUTO_PORT    (default 5515)  matching policy violations are quarantined
                                         automatically (same limits as watch mode: rate
                                         limit, never for WATCH_NEVER_AUTO_CRITICALITY)

Every syslog message is a raw event. It is only a trigger, never trusted on its own:

  1. the sender must be in OT_SYSLOG_ALLOWED (default: the Tenable OT appliance)
  2. the CEF 'externalId' is looked up through the Tenable OT API; an event that does
     not exist there is ignored, so a forged packet cannot quarantine anything
  3. the event's policy violation (finding) is read from the API — the decision is made
     on the finding, not on the raw event
  4. one decision per activation of the finding: further raw events of an active finding
     are ignored; if it resurfaces after being resolved, it is decided again

Keep-alive messages (CEF signature 8888) show that Tenable OT is still connected; a
warning is sent when they stop for OT_SYSLOG_KEEPALIVE_MINUTES.

TLS (recommended): with OT_SYSLOG_TLS_CERT / OT_SYSLOG_TLS_KEY the listeners accept only
TLS 1.2+ over TCP (UDP is switched off). Tenable OT verifies the tool's certificate against
the CA certificate stored with its syslog server (--setup-ot-syslog uploads it), so nobody
can pose as the tool and read or swallow the events.
"""
from __future__ import annotations
import ipaddress
import logging
import queue
import re
import socket
import ssl
import threading
import time
from dataclasses import dataclass
from typing import Callable, Optional

from . import config, notify
from .netutil import host_of_url
from .watch import activation_key

log = logging.getLogger("ot-quarantine")

KEEPALIVE_SIG = "8888"
TEST_SIG = "11"
ACTIVE = ("active", "resurfaced")
_MAX_MSG = 64 * 1024
_MAX_BUFFER = 1024 * 1024
_MAX_CONNECTIONS = 32


# ── CEF parsing ───────────────────────────────────────────────────────────────

_EXT_KEY = re.compile(r"(?:^|(?<=\s))([A-Za-z0-9_.]+)=")


def parse_cef(text: str) -> Optional[dict]:
    """Parse 'CEF:0|Vendor|Product|Version|SignatureID|Name|Severity|ext…' (syslog header
    in front is ignored). Returns None if the text holds no CEF record."""
    start = text.find("CEF:")
    if start < 0:
        return None
    body = text[start + 4:]
    header, cur, i, esc = [], [], 0, False
    while i < len(body) and len(header) < 7:
        ch = body[i]
        if esc:
            cur.append(ch)
            esc = False
        elif ch == "\\":
            esc = True
        elif ch == "|":
            header.append("".join(cur))
            cur = []
        else:
            cur.append(ch)
        i += 1
    if len(header) < 7:
        return None
    ext_text = body[i:]
    ext = {}
    keys = list(_EXT_KEY.finditer(ext_text))
    for n, m in enumerate(keys):
        end = keys[n + 1].start() if n + 1 < len(keys) else len(ext_text)
        val = ext_text[m.end():end].strip()
        ext[m.group(1)] = val.replace("\\=", "=").replace("\\n", "\n").replace("\\\\", "\\")
    # labelled custom fields: cs6Label=policy_name cs6=… → policy_name=…
    for key in list(ext):
        if key.endswith("Label") and ext[key]:
            base = key[:-5]
            if base in ext:
                ext.setdefault(ext[key], ext[base])
    return {"version": header[0], "vendor": header[1], "product": header[2],
            "product_version": header[3], "signature": header[4], "name": header[5],
            "severity": header[6], "ext": ext}


# ── TCP framing ───────────────────────────────────────────────────────────────

# A new RFC 3164 message starts with "<PRI>Mmm dd hh:mm:ss ".
_NEXT_MSG = re.compile(r"(?=<\d{1,3}>[A-Z][a-z]{2} [ \d]\d \d\d:\d\d:\d\d )")


class Framer:
    """Split a TCP syslog stream into messages: newline-terminated, octet-counted
    (RFC 6587) or simply back-to-back RFC 3164 messages without a terminator."""

    def __init__(self):
        self.buf = ""

    def feed(self, data: str) -> list:
        self.buf += data
        if len(self.buf) > _MAX_BUFFER:
            log.warning("SYSLOG: oversized stream data dropped (%d bytes).", len(self.buf))
            self.buf = ""
            return []
        out = []
        while self.buf:
            m = re.match(r"(\d{1,6}) <", self.buf)              # octet counting
            if m:
                n, head = int(m.group(1)), len(m.group(1)) + 1
                if len(self.buf) < head + n:
                    break
                out.append(self.buf[head:head + n])
                self.buf = self.buf[head + n:]
                continue
            nl = self.buf.find("\n")
            nxt = next((x.start() for x in _NEXT_MSG.finditer(self.buf) if x.start() > 0), -1)
            cut = min([x for x in (nl, nxt) if x >= 0], default=-1)
            if cut < 0:
                break
            out.append(self.buf[:cut])
            self.buf = self.buf[cut + 1 if cut == nl else cut:]
        return [m.strip() for m in out if m.strip()]

    def flush(self) -> list:
        rest, self.buf = self.buf.strip(), ""
        return [rest] if rest else []


# ── Settings ──────────────────────────────────────────────────────────────────

@dataclass
class TriggerSettings:
    bind: str = "0.0.0.0"
    ports: tuple = ((5514, "approve"), (5515, "auto"))
    allowed: tuple = ()
    tls_cert: str = ""
    tls_key: str = ""
    keepalive_minutes: int = 10

    @classmethod
    def from_env(cls) -> "TriggerSettings":
        ports = []
        for key, mode, default in (("OT_SYSLOG_APPROVE_PORT", "approve", "5514"),
                                   ("OT_SYSLOG_AUTO_PORT", "auto", "5515")):
            raw = config.get(key, default)
            if raw and raw != "0":
                try:
                    ports.append((int(raw), mode))
                except ValueError:
                    log.warning("%s=%r is not a port number — listener disabled.", key, raw)
        allowed = config.csv("OT_SYSLOG_ALLOWED") or [host_of_url(config.get("OT_URL"))]
        return cls(bind=config.get("OT_SYSLOG_BIND", "0.0.0.0"), ports=tuple(ports),
                   allowed=tuple(_resolve(a) for a in allowed if a),
                   tls_cert=config.get("OT_SYSLOG_TLS_CERT"), tls_key=config.get("OT_SYSLOG_TLS_KEY"),
                   keepalive_minutes=max(0, config.number("OT_SYSLOG_KEEPALIVE_MINUTES", 10)))


def _resolve(host: str) -> str:
    """Allowed senders are compared by IP; names are resolved once at start."""
    try:
        ipaddress.ip_network(host, strict=False)
        return host
    except ValueError:
        try:
            return socket.gethostbyname(host)
        except OSError:
            log.warning("OT_SYSLOG_ALLOWED: cannot resolve %r — it will never match.", host)
            return host


def server_tls_context(settings: "TriggerSettings") -> ssl.SSLContext:
    ctx = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    try:
        ctx.load_cert_chain(settings.tls_cert, settings.tls_key or None)
    except (OSError, ssl.SSLError) as exc:
        raise RuntimeError(f"Cannot load the syslog TLS certificate {settings.tls_cert!r} / key "
                           f"{settings.tls_key!r}: {exc}") from exc
    return ctx


def sender_allowed(ip: str, allowed: tuple) -> bool:
    if not allowed:
        return False
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    for a in allowed:
        try:
            if addr in ipaddress.ip_network(a, strict=False):
                return True
        except ValueError:
            continue
    return False


# ── Trigger ───────────────────────────────────────────────────────────────────

class SyslogTrigger:
    def __init__(self, settings: TriggerSettings, watcher, ot_factory: Callable = None,
                 now: Callable[[], float] = time.time, sleep: Callable[[float], None] = time.sleep):
        self.s = settings
        self.watcher = watcher
        self.store = watcher.store
        self.ot_factory = ot_factory or config.build_ot
        self.now = now
        self.sleep = sleep
        self.queue: "queue.Queue" = queue.Queue(maxsize=10000)
        self.last_keepalive: Optional[float] = None
        self._keepalive_alerted = False
        self._recent: dict = {}             # log_id -> time, drops duplicate deliveries
        self._rejected_log: dict = {}       # sender -> last warning time
        self._tls_fail_log: dict = {}       # sender -> last TLS-failure warning time
        self._conn_slots = threading.BoundedSemaphore(_MAX_CONNECTIONS)
        self.started = now()

    # entry point for listeners: never blocks on the API
    def submit(self, text: str, sender: str, mode: str) -> None:
        try:
            self.queue.put_nowait((text, sender, mode))
        except queue.Full:
            log.error("SYSLOG: queue full — message from %s dropped.", sender)

    def process(self, text: str, sender: str, mode: str) -> str:
        """Handle one syslog message. Returns a short result word (for logs and tests)."""
        if not sender_allowed(sender, self.s.allowed):
            last = self._rejected_log.get(sender, 0)
            if self.now() - last > 300:
                log.warning("SYSLOG: message from %s ignored — not in OT_SYSLOG_ALLOWED %s.",
                            sender, ",".join(self.s.allowed) or "(empty)")
                self._rejected_log[sender] = self.now()
            return "rejected-sender"
        cef = parse_cef(text)
        if not cef:
            log.debug("SYSLOG: non-CEF message from %s ignored.", sender)
            return "not-cef"
        if cef["vendor"].lower() != "tenable":
            return "foreign"
        if cef["signature"] == KEEPALIVE_SIG:
            self.last_keepalive = self.now()
            if self._keepalive_alerted:
                log.info("SYSLOG: keep-alive from Tenable OT is back.")
                self._keepalive_alerted = False
            return "keepalive"
        if cef["signature"] == TEST_SIG and "externalId" not in cef["ext"]:
            log.info("SYSLOG: test message from Tenable OT received on the %s port.", mode)
            return "test"
        raw_id = cef["ext"].get("externalId", "")
        try:
            log_id = int(raw_id)
        except ValueError:
            log.debug("SYSLOG: event without numeric externalId ignored: %s", cef["name"])
            return "no-id"
        if log_id in self._recent:
            return "duplicate-event"
        self._recent[log_id] = self.now()
        self._trim_recent()

        ot = self.ot_factory()
        event = None
        for attempt in range(3):            # the event can reach syslog before the database
            event = ot.get_event_by_log_id(log_id)
            if event:
                break
            self.sleep(2)
        if not event:
            log.warning("SYSLOG: event %s (%s) from %s does not exist on Tenable OT — ignored "
                        "(forged message or not stored).", log_id, cef["name"], sender)
            return "unverified"
        claimed = cef["ext"].get("policy_name", "").strip()
        actual = ((event.get("policy") or {}).get("title") or "").strip()
        if claimed and actual and claimed != actual:
            log.warning("SYSLOG: event %s claims policy %r but Tenable OT says %r — ignored.",
                        log_id, claimed, actual)
            return "unverified"
        fid = event.get("findingId")
        if not fid:
            log.info("SYSLOG: event %s has no policy violation — nothing to decide.", log_id)
            return "no-finding"
        finding = ot.get_finding_state(fid)
        if not finding or str(finding.get("status", "")).lower() not in ACTIVE:
            log.info("SYSLOG: violation %s of event %s is %s — ignored.", fid, log_id,
                     (finding or {}).get("status", "not found"))
            return "inactive"

        key = activation_key(finding)
        with self.store.transaction() as st:
            if key in st["seen"] or fid in st["seen"]:
                return "already-handled"
            st["seen"][key] = self.now()
        try:
            result = self.watcher._evaluate(ot, finding, mode=mode, source="syslog")
        except Exception:
            with self.store.transaction() as st:          # let the next raw event retry
                st["seen"].pop(key, None)
            raise
        log.info("SYSLOG: event %s → violation %s (%s, %s) via %s port → %s",
                 log_id, fid, finding.get("policyTitle"), finding.get("status"), mode, result)
        return result

    def _trim_recent(self) -> None:
        if len(self._recent) > 5000:
            cutoff = self.now() - 3600
            self._recent = {k: v for k, v in self._recent.items() if v > cutoff}

    def check_keepalive(self) -> None:
        if not self.s.keepalive_minutes:
            return
        last = self.last_keepalive or self.started
        if self.now() - last > self.s.keepalive_minutes * 60 and not self._keepalive_alerted:
            self._keepalive_alerted = True
            msg = (f"No keep-alive from Tenable OT for {self.s.keepalive_minutes} minutes. Check that the "
                   f"syslog servers in Tenable OT point to this host and that the firewall allows "
                   f"TCP {', '.join(str(p) for p, _ in self.s.ports)}.")
            log.warning("SYSLOG: %s", msg)
            notify.send("Tenable OT syslog trigger is silent", msg, {"source": "syslog"})

    # ── network ──────────────────────────────────────────────────────────────
    def _worker(self, stop: threading.Event) -> None:
        next_check = self.now() + 60
        while not stop.is_set():
            try:
                text, sender, mode = self.queue.get(timeout=1)
            except queue.Empty:
                text = None
            if text is not None:
                try:
                    self.process(text, sender, mode)
                except Exception as exc:                  # one bad message must not stop the service
                    log.error("SYSLOG: processing a message from %s failed: %s", sender, exc)
            if self.now() >= next_check:
                next_check = self.now() + 60
                self.check_keepalive()

    def _udp(self, sock: socket.socket, mode: str, stop: threading.Event) -> None:
        sock.settimeout(1)
        while not stop.is_set():
            try:
                data, addr = sock.recvfrom(_MAX_MSG)
            except socket.timeout:
                continue
            except OSError:
                break
            self.submit(data.decode("utf-8", "replace").strip(), addr[0], mode)

    def _tcp(self, sock: socket.socket, mode: str, stop: threading.Event, tls) -> None:
        sock.settimeout(1)
        while not stop.is_set():
            try:
                conn, addr = sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            if not sender_allowed(addr[0], self.s.allowed):
                self.process("", addr[0], mode)          # logs the rejection (rate limited)
                conn.close()
                continue
            if not self._conn_slots.acquire(blocking=False):
                log.warning("SYSLOG: too many connections — %s refused.", addr[0])
                conn.close()
                continue
            threading.Thread(target=self._connection, args=(conn, addr[0], mode, stop, tls),
                             daemon=True).start()

    def _connection(self, conn, sender: str, mode: str, stop: threading.Event, tls) -> None:
        framer = Framer()
        try:
            if tls:
                conn.settimeout(10)
                conn = tls.wrap_socket(conn, server_side=True)
            conn.settimeout(1)
            while not stop.is_set():
                try:
                    data = conn.recv(_MAX_MSG)
                except socket.timeout:
                    for m in framer.flush():              # idle: the last message is complete
                        self.submit(m, sender, mode)
                    continue
                if not data:
                    break
                for m in framer.feed(data.decode("utf-8", "replace")):
                    self.submit(m, sender, mode)
            for m in framer.flush():
                self.submit(m, sender, mode)
        except ssl.SSLError as exc:
            # Tenable OT retries every second when it rejects our certificate — log once per 5 min.
            if self.now() - self._tls_fail_log.get(sender, 0) > 300:
                self._tls_fail_log[sender] = self.now()
                log.warning("SYSLOG: TLS handshake with %s failed: %s — does Tenable OT have this host's "
                            "certificate as CA? Run: ot-quarantine --setup-ot-syslog", sender, exc)
        except OSError as exc:
            log.warning("SYSLOG: connection from %s ended with an error: %s", sender, exc)
        finally:
            try:
                conn.close()
            except OSError:
                pass
            self._conn_slots.release()

    def serve(self, stop: threading.Event) -> None:
        """Open the listeners and process messages until *stop* is set."""
        if not self.s.ports:
            raise RuntimeError("No syslog port configured (OT_SYSLOG_APPROVE_PORT / OT_SYSLOG_AUTO_PORT).")
        if not self.s.allowed:
            raise RuntimeError("OT_SYSLOG_ALLOWED is empty and OT_URL has no host — refusing to accept syslog.")
        tls = server_tls_context(self.s) if self.s.tls_cert else None
        sockets, threads = [], [threading.Thread(target=self._worker, args=(stop,), daemon=True)]
        for port, mode in self.s.ports:
            tcp = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            tcp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            tcp.bind((self.s.bind, port))
            tcp.listen(16)
            sockets.append(tcp)
            threads.append(threading.Thread(target=self._tcp, args=(tcp, mode, stop, tls), daemon=True))
            if not tls:                                    # UDP cannot be encrypted: TLS means TCP only
                udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                udp.bind((self.s.bind, port))
                sockets.append(udp)
                threads.append(threading.Thread(target=self._udp, args=(udp, mode, stop), daemon=True))
            log.info("SYSLOG: listening on %s:%d (%s) — %s", self.s.bind, port,
                     "TCP+TLS" if tls else "TCP+UDP, unencrypted",
                     "approval" if mode == "approve" else "auto-quarantine")
        log.info("SYSLOG: accepting messages from %s", ", ".join(self.s.allowed))
        for t in threads:
            t.start()
        stop.wait()
        for s in sockets:
            try:
                s.close()
            except OSError:
                pass
