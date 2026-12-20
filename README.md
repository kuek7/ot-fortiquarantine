# ot-fortiquarantine

Quarantine OT assets directly from Tenable OT Security findings — no manual FortiManager steps required.

When a critical finding appears (e.g. intrusion detection, unauthorized device), one command blocks the asset:

```
ot-quarantine                      # browse recent findings and pick one
ot-quarantine <FINDING_ID>         # quarantine a specific finding by ID
ot-quarantine --release            # browse quarantined devices and release one
ot-quarantine --release 10.0.0.42  # release a specific IP immediately
```

Or let Tenable OT Security trigger it: add the tool's syslog server as an action to the
policies you want automated, and violations are queued for approval (or quarantined
automatically):

```
ot-quarantine --pending            # quarantines waiting for approval
ot-quarantine --approve <ID>       # approve one (-y to skip the confirmation)
ot-quarantine --reject <ID> --reason "lab test"
```

The tool adds the asset's IP to a quarantine address group in FortiManager (or directly on a
FortiGate) and pushes the change to **every FortiGate that carries the quarantine rules** —
with safety checks so a push never carries more than intended.

---

## How it works

```
Tenable OT Security  →  ot-quarantine  →  FortiManager  →  FortiGate
   (finding ID)         (this tool)       (address group     (deny policy
                                          + policy push)      blocks traffic)
```

1. Fetches the finding's asset and IP from Tenable OT Security (GraphQL API)
2. Refuses protected addresses (management IPs, `PROTECTED_IPS`)
3. Creates a /32 host address object in FortiManager
4. Adds it to the quarantine address group (e.g. `OT-Quarantine`)
5. Pushes the change to every target FortiGate (see [Pushing to the FortiGate](#pushing-to-the-fortigate))

Release reverses steps 3–5 and removes the address object.

**Backends**

| Mode | When | Set |
|---|---|---|
| FortiManager | FortiGates managed by FortiManager | `FMG_URL` |
| FortiGate direct | Small sites without FortiManager | `FGT_URL`, leave `FMG_URL` empty |

---

## Requirements

- Docker (installed automatically by `install.sh`)
- Tenable OT Security with API access
- FortiManager 7.x/8.x managing at least one FortiGate — or a FortiGate 7.x/8.x on its own
- For API-key access: FortiManager 7.2.2+ ("API user")
- Linux server or Tenable OT Security appliance (Oracle Linux 8, Ubuntu 22+, Debian 11+, RHEL/Rocky 8/9)

No Python dependencies — uses only the standard library.

---

## Quick install

```bash
curl -fsSL https://raw.githubusercontent.com/dkunzli-cyber/ot-fortiquarantine/main/install.sh | sudo bash
```

Or clone and run locally:

```bash
git clone https://github.com/dkunzli-cyber/ot-fortiquarantine.git
cd ot-fortiquarantine
sudo bash install.sh
```

The installer:
- Installs Docker if not present
- Prompts for Tenable OT, FortiManager and (optionally) FortiGate access
- Can create a **dedicated least-privilege API user** on FortiManager / FortiGate for you: it uses
  an admin login once (not stored), and the API user only accepts connections from this server.
  Each server gets its own user: `ot-quarantine-api` is reused only if it already belongs to this
  server; if another server owns it, it is left untouched and `ot-quarantine-api-<ip>` (e.g.
  `ot-quarantine-api-10-0-0-52`) is created instead, so the other installation keeps working
- Asks how changes reach the firewall (FortiManager install, direct push, or manual)
- Asks which FortiGates receive quarantines (default: every one whose package has the rules)
- Optionally enables automation: the syslog trigger (recommended) or polling, plus notifications
- Generates the FortiManager API key itself over SSH with the admin login (manual fallback)
- Writes `config.env` (chmod 600, never world-readable)
- Builds and starts the Docker container, with a systemd service so it survives reboots
- Installs the `ot-quarantine` command system-wide
- Optionally runs `--setup-fm` (address group + quarantine rules) and `--setup-ot-syslog`

### Release builds and offline install

```bash
bash build_installer.sh             # → install-standalone.sh (source embedded)
bash build_installer.sh --offline   # → dist/…-offline.tar.gz with the Docker image, no internet needed on the target
```

Run on a Linux build machine with Docker. If `trivy` is installed the image is scanned; HIGH/CRITICAL
findings with an available fix abort the build unless `--allow-vulns` is given.

---

## FortiManager setup

The tool needs:
1. An **address group** (default: `OT-Quarantine`) — holds quarantined IPs
2. The **quarantine rules**, defined once as the policy block `OT-Quarantine-Rules` (FortiManager 7.0+):
   - `OT-Quarantine-Block` — group → any, action Deny
   - `OT-Quarantine-Inbound-Block` — any → group, action Deny
3. The block inserted at the **top** of the policy package of every FortiGate that should quarantine

```bash
ot-quarantine --setup-fm                      # group + policy block, pick the packages (default: all assigned)
ot-quarantine --setup-fm --packages all       # same, without asking
ot-quarantine --setup-fm --packages hall1,hall2
ot-quarantine --setup-fm --fm-setup=group     # group only
ot-quarantine --targets                       # which FortiGates / VDOMs get quarantines, and their state
ot-quarantine --sync-from-fgt --packages <pkg>  # import a FortiGate's objects and policies into its package
```

`--setup-fm` inserts the block at the top of each chosen package and moves it there if it is
lower. Install the packages once in FortiManager afterwards; from then on the tool installs by itself.

**Which firewalls get a quarantine?** The packages decide: every FortiGate / VDOM whose policy
package contains a deny rule for the group — directly or through the policy block — is a
target. Add the block to a new FortiGate's package and it is protected too; nothing to change in
the tool. To restrict it, set `FMG_TARGETS=fgt-hall1,fgt-hall2/ot`.

For FortiGate-direct mode use `ot-quarantine --setup-fw`.

---

## Pushing to the FortiGate

A FortiManager install pushes **everything** pending for the device, not only the quarantine
change. `FMG_PUSH_MODE` decides how the change reaches the firewalls:

| `FMG_PUSH_MODE` | Behaviour |
|---|---|
| `fortimanager` (default) | Install from FortiManager to **each target**, protected by the checks below |
| `direct` | Write the change to FortiManager **and** push only the quarantine address object + group straight to the FortiGate REST API. Nothing else is installed. Needs `FGT_URL` + `FGT_API_KEY`. Recommended for single-FortiGate sites. |

With `FMG_AUTO_INSTALL=false` nothing is pushed; the tool says so and exits with code 2.

**Safety checks before an install from FortiManager** — run for every target on its own. A
quarantine is reported as active only when **all** targets have it; the result lists each
FortiGate (e.g. `1 of 2 firewalls have the change | fgt-a: pushed | fgt-b: held …`).

| Check | Setting | What happens |
|---|---|---|
| Other pending changes, or FortiGate out of sync | `FMG_PUSH_GUARD=strict` (default) / `warn` / `off` | Push is **held** and the reason shown. Interactive users may choose to push anyway. |
| Device's policy package is empty, or holds only the two quarantine rules | `FMG_EMPTY_PACKAGE_GUARD=true` (default) | Push is **blocked** — installing would delete every other rule on the FortiGate. Typical after a FortiManager reset. "Push anyway" does not override this. Restore the package in FortiManager first. |
| ADOM locking | `FMG_WORKSPACE=auto` / `on` / `off` | In workspace mode the ADOM is locked, committed and unlocked around the change. Workflow mode is not supported. |

The result always states honestly whether the change is **active on the firewall** or only staged.

---

## Automation: syslog trigger (recommended)

Tenable OT pushes policy events to the tool. **You decide per policy** in Tenable OT by adding
one of the tool's syslog servers as an action of the policy:

| Syslog server in Tenable OT | Port | What happens with a violation of that policy |
|---|---|---|
| `ot-fortiquarantine (approval)` | `OT_SYSLOG_APPROVE_PORT` (5514) | Queued: `--pending`, `--approve <ID>`, `--reject <ID>` |
| `ot-fortiquarantine (auto-quarantine)` | `OT_SYSLOG_AUTO_PORT` (5515) | Quarantined automatically (rate limit and criticality rules below) |

Policies without such an action are never touched. Create both servers with
`ot-quarantine --setup-ot-syslog --test` (the installer does it), set `OT_SYSLOG_ENABLED=true`.

How a message is handled:
1. Only senders in `OT_SYSLOG_ALLOWED` (default: the Tenable OT appliance) are accepted.
2. The raw event's ID (CEF `externalId`) is **looked up through the Tenable OT API**. An event that
   does not exist there is ignored — a forged syslog packet cannot quarantine anything.
3. The decision is made on the event's **policy violation** (finding), not on the raw event: one
   violation, however many raw events it collects, leads to one decision. Resolved violations are
   ignored; when a violation **resurfaces** after being resolved it is decided again.
4. Keep-alive messages are watched; a notification is sent when they stop for
   `OT_SYSLOG_KEEPALIVE_MINUTES`.

**TLS (recommended, the installer's default):** the installer creates a self-signed certificate
for the server in `certs/` (mounted read-only into the container) and `--setup-ot-syslog` stores
it in Tenable OT as the CA of both syslog servers. Tenable OT then connects with TLS 1.2+/1.3 and
**verifies the certificate** — with any other certificate it refuses to deliver, so nobody can pose
as the tool to read or swallow events. With TLS the listeners accept TCP+TLS only (no UDP, no
plain text). Own CA: set `OT_SYSLOG_TLS_CERT`, `OT_SYSLOG_TLS_KEY` and `OT_SYSLOG_TLS_CA`. Without
TLS the events cross the network unencrypted.

Run it in the foreground for testing: `ot-quarantine --syslog`.

## Automation: polling (watch mode)

With `WATCH_ENABLED=true` the container polls Tenable OT Security instead and turns new findings
into quarantine requests:

| `WATCH_MODE` | Behaviour |
|---|---|
| `approve` (default) | Queue for approval (`--pending`, `--approve`, `--reject`). Policies listed in `WATCH_AUTO_POLICIES` are quarantined automatically. |
| `auto` | Quarantine automatically |
| `notify` | Only notify |

Safety limits (also used by the syslog trigger): `WATCH_NEVER_AUTO_CRITICALITY` (assets that always
need approval), `WATCH_AUTO_MAX_PER_HOUR`, `WATCH_PENDING_HOURS`. Polling only: `WATCH_MIN_SEVERITY`,
`WATCH_POLICIES`; on first start existing findings are only recorded (`WATCH_INCLUDE_EXISTING=false`).

Notifications: audit log and syslog always; optionally a webhook (Slack, Teams, Mattermost, …) and e-mail via SMTP.

Run the watcher in the foreground for testing: `ot-quarantine --watch --once`.

---

## Configuration

Copy `config.example.env` to `.env` (or `config.env`) and fill in your values. The example file documents
every setting; the most important ones:

| Variable | Description |
|---|---|
| `OT_URL`, `OT_API_KEY` | Tenable OT Security URL and API key |
| `OT_SITE_UUID` | Site to query (blank = auto if only one; `--list-sites` shows them) |
| `FMG_URL` | FortiManager URL |
| `FMG_API_KEY` | API key of the FortiManager API user (preferred) |
| `FMG_USERNAME`, `FMG_PASSWORD` | Fallback admin login, only used without `FMG_API_KEY` |
| `FMG_ADOM` | FortiManager ADOM (default: `root`) |
| `FMG_TARGETS` | Restrict quarantines to these FortiGates (`dev` or `dev/vdom`, comma separated). Empty = every FortiGate whose package has the quarantine rules |
| `FMG_QUARANTINE_GROUP` | Address group name (default: `OT-Quarantine`) |
| `FMG_AUTO_INSTALL`, `FMG_PUSH_MODE`, `FMG_PUSH_GUARD`, `FMG_EMPTY_PACKAGE_GUARD`, `FMG_WORKSPACE` | See [Pushing to the FortiGate](#pushing-to-the-fortigate) |
| `FGT_URL`, `FGT_API_KEY` | FortiGate (direct mode or direct push) |
| `PROTECTED_IPS` | IPs/CIDRs that must never be quarantined (management IPs are always protected) |
| `OT_SYSLOG_*` | Syslog trigger from Tenable OT |
| `WATCH_*`, `SMTP_*` | Polling, automation limits and notifications |
| `LOG_FILE`, `SYSLOG_*` | Audit log and SIEM forwarding |
| `TLS_VERIFY`, `TLS_CA_FILE` | Certificate verification (default off for lab/self-signed certs) |

---

## Development

Run directly without Docker:

```bash
python3 -m venv .venv && source .venv/bin/activate
cp config.example.env .env
python3 quarantine.py --help
python3 -m unittest discover -s tests -t .     # run the tests
```

Project layout:

```
quarantine.py            main CLI entry point
lib/
  actions.py             quarantine / release with all safety checks (shared by CLI and watcher)
  config.py              configuration helpers
  fortimanager.py        FortiManager JSON-RPC client
  fortigate.py           FortiGate REST API client (direct mode and direct push)
  tenable_ot.py          Tenable OT Security GraphQL client
  watch.py               decisions, approvals, auto-quarantine limits, polling
  syslog_trigger.py      syslog receiver: CEF parsing, API verification, one decision per violation
  notify.py              audit log, syslog, webhook and e-mail notifications
  provision.py           creates least-privilege API users on FortiManager / FortiGate
  netutil.py             IP validation, protected IPs, object naming, TLS contexts
  models.py              shared data models
  display.py             terminal UI helpers
  http_client.py         shared TLS-aware HTTP client
tests/                   unit tests (unittest)
install.sh               interactive installer for customer deployments
build_installer.sh       builds install-standalone.sh and the offline bundle
Dockerfile, docker-compose.yml
config.example.env       all settings, documented
```

---

## What it changes and produces

- **FortiManager / FortiGate:** one `/32` address object per quarantined IP (prefix `OT-Q-`), its
  membership in the quarantine group, and — via `--setup-fm` — the group, the policy block
  `<group>-Rules` and its position at the top of the chosen packages. Installs are started from
  FortiManager (or, with `FMG_PUSH_MODE=direct`, only the object + group go to the FortiGate API).
- **Tenable OT Security:** reads findings, events and assets; optionally resolves a finding (asks
  first); `--setup-ot-syslog` creates two syslog servers. Policies are never changed by the tool.
- **Local:** audit log (`logs/quarantine-audit.log`), approval state (`logs/watch-state.json`),
  `config.env`, and the syslog TLS certificate in `certs/`.
- **Console output:** the result of every action, stating whether it is active on each firewall.
- **Exit codes:** `0` done, `1` error, `2` changed in FortiManager but not (yet) active on the firewall.

---

## Network connections

Everything the tool and the installer connect to — nothing else, no telemetry:

| From | To | Why | When |
|---|---|---|---|
| tool | Tenable OT Security `OT_URL` (HTTPS, GraphQL) | read findings/events/assets, resolve findings, create syslog servers | always |
| tool | FortiManager `FMG_URL` (HTTPS, JSON-RPC) | address objects, group, policy block, installs | FortiManager mode |
| tool | FortiGate `FGT_URL` (HTTPS, REST) | address objects + group | FortiGate-direct mode or `FMG_PUSH_MODE=direct` |
| Tenable OT | tool, TCP `OT_SYSLOG_*_PORT` (TLS by default) | policy events (syslog trigger) | `OT_SYSLOG_ENABLED=true` |
| tool | `WATCH_WEBHOOK_URL` (HTTPS) | approval / auto-quarantine notifications (asset, IP, policy, finding ID) | only if set |
| tool | `SMTP_HOST` | the same notifications by e-mail | only if set |
| tool | `SYSLOG_HOST` | audit events to your SIEM | only if set |
| installer | FortiManager over SSH (admin login, once) | generate the API user's key | only when it creates the API user |
| installer | download.docker.com, Docker Hub (`python:3.12-slim`), Debian mirrors | install Docker, build the image | online install only — the offline bundle needs none |
| installer | github.com/dkunzli-cyber/ot-fortiquarantine | fetch the source when not run from a checkout | `curl … \| bash` install only |

---

## Known limitations

- **FortiManager install pushes everything pending** for a device. The pending-change guard holds
  such pushes; `FMG_PUSH_MODE=direct` avoids it but supports one FortiGate only.
- **Policy blocks need FortiManager 7.0+**; on older versions create the two deny rules in each
  package yourself — the tool finds them the same way. API keys need FortiManager 7.2.2+ (otherwise admin login).
- **Workflow mode** (FortiManager approval sessions) is not supported; workspace mode is.
- **IPv4 only.** Assets without an IPv4 address cannot be quarantined.
- **Quarantine blocks all traffic of the host** through the firewalls that carry the rules — traffic
  that does not cross those firewalls (same subnet / switch) is not affected.
- **Automatic quarantine of OT assets can stop a process.** Use the approval port/mode first,
  list safety-critical systems in `PROTECTED_IPS`, keep `WATCH_NEVER_AUTO_CRITICALITY` and the rate limit.
- **TLS verification of the management APIs is off by default** (self-signed certificates are
  common in OT labs). Enable `TLS_VERIFY=true` with `TLS_CA_FILE` in production.
- The syslog trigger needs Tenable OT Security with syslog actions (tested with 4.8) and CEF output.
- Tested in a lab with Tenable OT Security 4.8, FortiManager 8.0 and a FortiGate Rugged 70F —
  not a certification for your environment. Test before production use.

---

## Security notes

- Prefer dedicated API users (`FMG_API_KEY`, `FGT_API_KEY`) with only the rights the tool needs;
  the installer can create them and restrict them to this server's IP
- `config.env` is created with `chmod 600` — readable only by root
- Management addresses and `PROTECTED_IPS` can never be quarantined
- TLS verification is disabled by default for lab/self-signed certs; enable it for production (`TLS_VERIFY=true`, `TLS_CA_FILE`)
- API keys and passwords are never logged
- Rotate credentials after any exposure

---

## License

MIT — see [LICENSE](LICENSE).
