# ot-fortiquarantine

Quarantine OT assets directly from Tenable OT Security findings — no manual FortiManager steps required.

When a critical finding appears (e.g. intrusion detection, unauthorized device), one command blocks the asset:

```
ot-quarantine                      # browse recent findings and pick one
ot-quarantine <FINDING_ID>         # quarantine a specific finding by ID
ot-quarantine --release            # browse quarantined devices and release one
ot-quarantine --release 10.0.0.42  # release a specific IP immediately
```

The tool adds the asset's IP to a FortiManager address group, then auto-pushes the config to your FortiGate(s).

---

## How it works

```
Tenable OT Security  →  ot-quarantine  →  FortiManager  →  FortiGate
   (finding ID)         (this tool)       (address group     (deny policy
                                          + policy push)      blocks traffic)
```

1. Fetches the finding's source IP from Tenable OT Security
2. Creates a host address object in FortiManager
3. Adds it to the quarantine address group (e.g. `OT-Quarantine`)
4. Auto-installs the policy package to the FortiGate device(s)

Release reverses steps 2–4 and removes the address object.

---

## Requirements

- Docker (installed automatically by `install.sh`)
- Tenable OT Security with API access
- FortiManager managing at least one FortiGate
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
- Prompts for all credentials (Tenable OT, FortiManager, optional FortiGate direct access)
- Writes `config.env` (chmod 600, never world-readable)
- Builds and starts the Docker container
- Installs the `ot-quarantine` command system-wide
- Creates a systemd service so the container survives reboots
- Optionally runs `--setup-fm` to create the address group and deny policies in FortiManager

---

## FortiManager setup

The tool needs:
1. An **address group** (default: `OT-Quarantine`) — holds quarantined IPs
2. Two **firewall policies** at the top of your policy package:
   - `OT-Quarantine-Block` — source group → any, action Deny
   - `OT-Quarantine-Inbound-Block` — any → source group, action Deny

Create them automatically:

```bash
ot-quarantine --setup-fm           # group + both policies
ot-quarantine --setup-fm --fm-setup=group   # group only
```

> **Important:** The deny policies must be at the **top** of your policy package so they take effect before any allow rules.

---

## Configuration

Copy `config.example.env` to `.env` (or `config.env`) and fill in your values:

```bash
cp config.example.env .env
```

| Variable | Description |
|---|---|
| `OT_URL` | Tenable OT Security URL (e.g. `https://10.0.0.222`) |
| `OT_API_KEY` | Tenable OT Security API key |
| `FMG_URL` | FortiManager URL (e.g. `https://192.168.1.200`) |
| `FMG_USERNAME` | FortiManager admin username |
| `FMG_PASSWORD` | FortiManager admin password |
| `FMG_ADOM` | FortiManager ADOM (default: `root`) |
| `FMG_QUARANTINE_GROUP` | Address group name (default: `OT-Quarantine`) |
| `FMG_AUTO_INSTALL` | Auto-push config after quarantine/release (`true`/`false`) |
| `FMG_DEVICE_NAME` | FortiGate device name in FM (auto-detected if blank) |
| `FGT_URL` | FortiGate direct URL (optional, improves reliability) |
| `FGT_USERNAME` | FortiGate admin username |
| `FGT_PASSWORD` | FortiGate admin password |
| `TLS_VERIFY` | Verify TLS certificates (`true`/`false`, default `false`) |

---

## Development

Run directly without Docker:

```bash
python3 -m venv .venv && source .venv/bin/activate
cp config.example.env .env
python3 quarantine.py --help
```

Project layout:

```
quarantine.py          main CLI entry point
lib/
  fortimanager.py      FortiManager JSON-RPC client
  tenable_ot.py        Tenable OT Security REST client
  models.py            shared data models
  display.py           terminal UI helpers (rich colours, tables)
  http_client.py       shared TLS-aware HTTP client
install.sh             interactive installer for customer deployments
Dockerfile
config.example.env
```

---

## Security notes

- `config.env` is created with `chmod 600` — readable only by root
- TLS verification is disabled by default for lab/self-signed certs; enable for production (`TLS_VERIFY=true`)
- API keys and passwords are never logged
- Rotate credentials after any exposure

---

## License

MIT
