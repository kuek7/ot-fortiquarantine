# ot-fortiquarantine

Quarantine OT assets directly from Tenable OT Security findings — no manual FortiManager steps required.

When a critical finding appears (e.g. intrusion detection, unauthorized device), one command blocks the asset:

```
ot-quarantine                      # browse recent findings and pick one
ot-quarantine <FINDING_ID>         # quarantine a specific finding by ID
ot-quarantine --release            # browse quarantined devices and release one
ot-quarantine --release 10.0.0.42  # release a specific IP immediately
```

Or let it watch Tenable OT Security and ask an operator for approval:

```
ot-quarantine --pending            # quarantines waiting for approval
ot-quarantine --approve <ID>       # approve one (-y to skip the confirmation)
ot-quarantine --reject <ID> --reason "lab test"
```

The tool adds the asset's IP to a quarantine address group in FortiManager (or directly on a
FortiGate) and pushes the change to the firewall — with safety checks so a push never carries
more than intended.

---

## How it works

```
Tenable OT Security  →  ot-quarantine  →  FortiManager  →  FortiGate
   (finding ID)         (this tool)       (address group     (deny policy
                                          + policy push)      blocks traffic)
```

1. Fetches the finding's source IP from Tenable OT Security (GraphQL API)
2. Refuses protected addresses (management IPs, `PROTECTED_IPS`)
3. Creates a /32 host address object in FortiManager
4. Adds it to the quarantine address group (e.g. `OT-Quarantine`)
5. Pushes the change to the FortiGate (see [Pushing to the FortiGate](#pushing-to-the-fortigate))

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
- Optionally enables watch mode and notifications
- Writes `config.env` (chmod 600, never world-readable)
- Builds and starts the Docker container, with a systemd service so it survives reboots
- Installs the `ot-quarantine` command system-wide
- Optionally runs `--setup-fm` to create the address group and deny policies in FortiManager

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
2. Two **firewall policies** at the top of your policy package:
   - `OT-Quarantine-Block` — source group → any, action Deny
   - `OT-Quarantine-Inbound-Block` — any → source group, action Deny

Create them automatically:

```bash
ot-quarantine --setup-fm                      # group + both policies
ot-quarantine --setup-fm --fm-setup=group     # group only
ot-quarantine --sync-from-fgt                 # import the FortiGate's objects and policies into FortiManager
```

For FortiGate-direct mode use `ot-quarantine --setup-fw`.

> **Important:** The deny policies must be at the **top** of your policy package so they take effect before any allow rules.

---

## Pushing to the FortiGate

A FortiManager install pushes **everything** pending for the device, not only the quarantine
change. `FMG_PUSH_MODE` decides how the change reaches the firewall:

| `FMG_PUSH_MODE` | Behaviour |
|---|---|
| `fortimanager` (default) | Install from FortiManager, protected by the checks below |
| `direct` | Write the change to FortiManager **and** push only the quarantine address object + group straight to the FortiGate REST API. Nothing else is installed. Needs `FGT_URL` + `FGT_API_KEY`. Recommended for single-FortiGate sites. |

With `FMG_AUTO_INSTALL=false` nothing is pushed; the tool says so and exits with code 2.

**Safety checks before an install from FortiManager**

| Check | Setting | What happens |
|---|---|---|
| Other pending changes, or FortiGate out of sync | `FMG_PUSH_GUARD=strict` (default) / `warn` / `off` | Push is **held** and the reason shown. Interactive users may choose to push anyway. |
| Device's policy package is empty, or holds only the two quarantine rules | `FMG_EMPTY_PACKAGE_GUARD=true` (default) | Push is **blocked** — installing would delete every other rule on the FortiGate. Typical after a FortiManager reset. "Push anyway" does not override this. Restore the package in FortiManager first. |
| ADOM locking | `FMG_WORKSPACE=auto` / `on` / `off` | In workspace mode the ADOM is locked, committed and unlocked around the change. Workflow mode is not supported. |

The result always states honestly whether the change is **active on the firewall** or only staged.

---

## Watch mode

With `WATCH_ENABLED=true` the container polls Tenable OT Security and turns new findings into
quarantine requests:

| `WATCH_MODE` | Behaviour |
|---|---|
| `approve` (default) | Queue for approval (`--pending`, `--approve`, `--reject`). Policies listed in `WATCH_AUTO_POLICIES` are quarantined automatically. |
| `auto` | Quarantine automatically |
| `notify` | Only notify |

Safety limits: `WATCH_MIN_SEVERITY`, `WATCH_NEVER_AUTO_CRITICALITY` (assets that always need approval),
`WATCH_AUTO_MAX_PER_HOUR`, `WATCH_PENDING_HOURS`. On first start existing findings are only recorded
(`WATCH_INCLUDE_EXISTING=false`).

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
| `FMG_DEVICE_NAME` | FortiGate device name in FortiManager (strongly recommended with several devices) |
| `FMG_QUARANTINE_GROUP` | Address group name (default: `OT-Quarantine`) |
| `FMG_AUTO_INSTALL`, `FMG_PUSH_MODE`, `FMG_PUSH_GUARD`, `FMG_EMPTY_PACKAGE_GUARD`, `FMG_WORKSPACE` | See [Pushing to the FortiGate](#pushing-to-the-fortigate) |
| `FGT_URL`, `FGT_API_KEY` | FortiGate (direct mode, direct push, or device matching) |
| `PROTECTED_IPS` | IPs/CIDRs that must never be quarantined (management IPs are always protected) |
| `WATCH_*`, `SMTP_*` | Watch mode and notifications |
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
  watch.py               watch mode: polling, approvals, auto-quarantine limits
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

MIT
