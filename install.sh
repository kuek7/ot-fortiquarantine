#!/usr/bin/env bash
# ot-fortiquarantine installer
# Usage: bash install.sh
# Tested on: Oracle Linux 8, Ubuntu 22+, Debian 11+, RHEL 8/9, Rocky Linux 8/9
set -euo pipefail

GITHUB_REPO="https://github.com/dkunzli-cyber/ot-fortiquarantine"
INSTALL_DIR="/opt/ot-fortiquarantine"
SERVICE_NAME="ot-quarantine"
CMD_NAME="ot-quarantine"

# Embedded source tarball (base64-encoded .tar.gz) — injected by build_installer.sh.
# Empty string = not embedded; installer will fall back to local files or GitHub clone.
_EMBEDDED_SRC=""

# ── Colours ───────────────────────────────────────────────────────────────────
R='\033[0m'; BOLD='\033[1m'; DIM='\033[2m'
RED='\033[31m'; GRN='\033[32m'; YLW='\033[33m'; CYN='\033[36m'

_ok()  { echo -e "${GRN}${BOLD}  ✓${R}  $*"; }
_info(){ echo -e "${CYN}  →${R}  $*"; }
_warn(){ echo -e "${YLW}  !${R}  $*"; }
_err() { echo -e "${RED}${BOLD}  ✗  $*${R}" >&2; }
_hdr() { echo -e "\n${BOLD}${CYN}━━  $*  ━━${R}"; }
_field() {
    # _field "Title" "What it is" ["Hint: where to find it"]
    echo
    echo -e "  ${BOLD}${CYN}▸ $1${R}"
    echo -e "  $2"
    [[ -n "${3:-}" ]] && echo -e "  ${DIM}$3${R}"
}
_ask() {
    # Always read/write via /dev/tty so prompts work inside $() substitutions.
    local prompt="$1" default="${2:-}" var
    local hint="${default:+  ${DIM}[${default}]${R}}"
    printf "${BOLD}  %s${R}%b: " "$prompt" "$hint" >/dev/tty
    IFS= read -r var </dev/tty || var=""
    echo "${var:-$default}"
}
_ask_secret() {
    local prompt="$1" var
    printf "${BOLD}  %s${R}: " "$prompt" >/dev/tty
    IFS= read -rs var </dev/tty || var=""
    echo >/dev/tty
    echo "$var"
}
_choose() {
    # _choose "prompt" opt1 opt2 opt3  → prints chosen index (1-based)
    local prompt="$1"; shift; local opts=("$@")
    { echo -e "\n${BOLD}  $prompt${R}";
      for i in "${!opts[@]}"; do echo -e "    ${CYN}[$((i+1))]${R} ${opts[$i]}"; done
    } >/dev/tty
    while true; do
        printf "${BOLD}  Choice [1]:${R} " >/dev/tty
        IFS= read -r sel </dev/tty || sel=""
        sel="${sel:-1}"
        if [[ "$sel" =~ ^[0-9]+$ ]] && (( sel >= 1 && sel <= ${#opts[@]} )); then
            echo "$sel"; return
        fi
        echo "  Please enter a number 1–${#opts[@]}." >/dev/tty
    done
}
_confirm() {
    printf "${BOLD}  $1 [y/N]:${R} " >/dev/tty
    IFS= read -r ans </dev/tty || ans=""
    [[ "${ans,,}" == "y" || "${ans,,}" == "yes" ]]
}

# ── Detect if running on the Tenable OT Security appliance (ICP) ─────────────
ON_ICP=false
if systemctl list-units --type=service --state=active 2>/dev/null | grep -qi "tenable\|ot-security\|ot_security"; then
    ON_ICP=true
elif curl -sk --max-time 2 https://localhost/api/v1/health &>/dev/null; then
    ON_ICP=true
fi

# ── Root check ────────────────────────────────────────────────────────────────
if [[ $EUID -ne 0 ]]; then
    _err "This installer must run as root (or with sudo)."
    echo "  Run:  sudo bash install.sh"
    exit 1
fi

clear
echo -e "${BOLD}${CYN}"
cat <<'BANNER'
  ╔══════════════════════════════════════════════════════╗
  ║        ot-fortiquarantine  —  installer              ║
  ║   Tenable OT Security  →  FortiManager quarantine    ║
  ╚══════════════════════════════════════════════════════╝
BANNER
echo -e "${R}"
echo "  This script will:"
echo "    • Install Docker (if not present)"
echo "    • Deploy the ot-fortiquarantine container"
echo "    • Configure all credentials"
echo "    • Install the 'ot-quarantine' command system-wide"
echo "    • Set up auto-start on reboot"
echo "    • Optionally configure FortiManager (group + policies)"
echo

# ── Step 1: Docker ────────────────────────────────────────────────────────────
_hdr "Step 1 — Docker"

if command -v docker &>/dev/null && docker info &>/dev/null 2>&1; then
    _ok "Docker is installed and running ($(docker --version | cut -d' ' -f3 | tr -d ','))"
else
    _info "Docker not found — installing…"
    if command -v apt-get &>/dev/null; then
        apt-get update -qq
        apt-get install -y -qq ca-certificates curl gnupg
        install -m 0755 -d /etc/apt/keyrings
        curl -fsSL https://download.docker.com/linux/$(. /etc/os-release && echo "$ID")/gpg \
            | gpg --dearmor -o /etc/apt/keyrings/docker.gpg
        echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.gpg] \
            https://download.docker.com/linux/$(. /etc/os-release && echo "$ID") \
            $(. /etc/os-release && echo "$VERSION_CODENAME") stable" \
            > /etc/apt/sources.list.d/docker.list
        apt-get update -qq
        apt-get install -y -qq docker-ce docker-ce-cli containerd.io docker-compose-plugin
    elif command -v dnf &>/dev/null; then
        dnf install -y -q dnf-plugins-core
        dnf config-manager --add-repo https://download.docker.com/linux/centos/docker-ce.repo 2>/dev/null || true
        dnf install -y -q docker-ce docker-ce-cli containerd.io docker-compose-plugin
    elif command -v yum &>/dev/null; then
        yum install -y -q yum-utils
        yum-config-manager --add-repo https://download.docker.com/linux/centos/docker-ce.repo
        yum install -y -q docker-ce docker-ce-cli containerd.io docker-compose-plugin
    else
        _err "Unsupported OS — install Docker manually from https://docs.docker.com/engine/install/"
        exit 1
    fi
    systemctl enable --now docker
    _ok "Docker installed and started."
fi

# ── Step 2: Source code ───────────────────────────────────────────────────────
_hdr "Step 2 — Source code"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

if [[ -f "$SCRIPT_DIR/quarantine.py" && -d "$SCRIPT_DIR/lib" ]]; then
    _info "Using source from script directory: $SCRIPT_DIR"
    SOURCE_DIR="$SCRIPT_DIR"
elif [[ -n "$_EMBEDDED_SRC" ]]; then
    _info "Extracting embedded source…"
    rm -rf /tmp/ot-fortiquarantine-src
    mkdir -p /tmp/ot-fortiquarantine-src
    echo "$_EMBEDDED_SRC" | base64 -d | tar -xz -C /tmp/ot-fortiquarantine-src
    SOURCE_DIR="/tmp/ot-fortiquarantine-src"
    _ok "Source extracted from installer."
elif command -v git &>/dev/null && curl -sf --max-time 5 "https://github.com" &>/dev/null; then
    _info "Cloning from GitHub…"
    git clone --depth=1 "$GITHUB_REPO" /tmp/ot-fortiquarantine-src 2>&1 | sed 's/^/    /'
    SOURCE_DIR="/tmp/ot-fortiquarantine-src"
    _ok "Source cloned."
else
    _err "Could not find source code."
    echo "  Either:"
    echo "    a) Run this script from the ot-fortiquarantine project directory, OR"
    echo "    b) Use the standalone installer (build_installer.sh) for offline deployments, OR"
    echo "    c) Ensure git and internet access are available to clone from GitHub"
    exit 1
fi

mkdir -p "$INSTALL_DIR"
cp -r "$SOURCE_DIR/." "$INSTALL_DIR/"
_ok "Files installed to $INSTALL_DIR"

# ── Step 3: Configuration ─────────────────────────────────────────────────────
_hdr "Step 3 — Configuration  (9 questions)"
echo "  Answer each question. Press Enter to accept the value shown in [brackets]."

# 1 ── OT Security URL ─────────────────────────────────────────────────────────
if [[ "$ON_ICP" == "true" ]]; then
    OT_URL="https://localhost"
    _ok "Detected: running on the Tenable OT Security appliance — using https://localhost"
else
    _field "Tenable OT Security — Appliance URL  [1/9]" \
        "The URL of your Tenable OT Security appliance — the same address you open in a browser to log in." \
        "Example: https://10.0.0.222"
    OT_URL=$(_ask "Appliance URL" "https://10.0.0.222")
fi

# 2 ── OT Security API key ─────────────────────────────────────────────────────
_field "Tenable OT Security — API Key  [2/9]" \
    "The API key the tool uses to query findings. Input is hidden." \
    "Where to find it: OT Security web UI → Settings → API Keys → Create key"
while true; do
    OT_API_KEY=$(_ask_secret "API key")
    if [[ -z "$OT_API_KEY" ]]; then
        _warn "API key cannot be empty. Please try again."
        continue
    fi
    _info "Verifying API key against ${OT_URL}…"
    HTTP_CODE=$(curl -sk -o /dev/null -w "%{http_code}" --max-time 5 \
        -X POST "${OT_URL}/graphql" \
        -H "Content-Type: application/json" \
        -H "X-APIKeys: key=${OT_API_KEY}" \
        -d '{"query":"{ sites { id } }"}' 2>/dev/null || echo "000")
    if [[ "$HTTP_CODE" == "200" ]]; then
        _ok "API key verified successfully."
        break
    elif [[ "$HTTP_CODE" == "401" || "$HTTP_CODE" == "403" ]]; then
        _warn "API key rejected (HTTP ${HTTP_CODE}). Please check and re-enter."
    elif [[ "$HTTP_CODE" == "000" ]]; then
        _warn "Could not reach ${OT_URL} — check the URL or network. Re-enter to try again."
    else
        _warn "Unexpected response (HTTP ${HTTP_CODE}). Re-enter to try again."
    fi
done

# 3 ── FortiManager URL ────────────────────────────────────────────────────────
_field "FortiManager — URL  [3/9]" \
    "The URL of your FortiManager — the same address you open in a browser to log in." \
    "Example: https://10.0.0.200"
FMG_URL=$(_ask "FortiManager URL" "https://10.0.0.200")

# 4 ── FortiManager credentials ───────────────────────────────────────────────
_field "FortiManager — Admin Username  [4/9]" \
    "The admin account the tool will use to manage address objects and push policies."
FMG_USERNAME=$(_ask "Username" "admin")

_field "FortiManager — Admin Password  [5/9]" \
    "Password for the FortiManager admin account above. Input is hidden."
FMG_PASSWORD=$(_ask_secret "Password")

# 5 ── FortiManager ADOM ───────────────────────────────────────────────────────
_field "FortiManager — ADOM  [6/9]" \
    "Administrative Domain that manages your FortiGate(s). Most deployments use 'root'." \
    "Where to find it: in FortiManager, the ADOM name appears in the top-left dropdown menu."
FMG_ADOM=$(_ask "ADOM name" "root")

# 6 ── Quarantine group ────────────────────────────────────────────────────────
_field "FortiManager — Quarantine Group Name  [7/9]" \
    "Name of the address group in FortiManager that holds quarantined devices." \
    "The installer will create this group and the deny policies automatically in Step 8."
FMG_QUARANTINE_GROUP=$(_ask "Group name" "OT-Quarantine")

# 7 ── Auto-push ───────────────────────────────────────────────────────────────
_field "FortiManager — Auto-push Policy  [8/9]" \
    "If enabled, the firewall policy is pushed to the FortiGate automatically after every" \
    "quarantine or release. If disabled, you must push the policy manually in FortiManager."
if _confirm "Automatically push policy to firewall after quarantine/release?"; then
    FMG_AUTO_INSTALL="true"
    _ok "Auto-push enabled."
else
    FMG_AUTO_INSTALL="false"
    _warn "Auto-push disabled — remember to push policy manually after each quarantine/release."
fi

# 8 ── FortiGate direct access ─────────────────────────────────────────────────
_field "FortiGate — Direct Access  [9/9]  (recommended)" \
    "Direct access lets the tool create address objects on the firewall immediately," \
    "without waiting for FortiManager to sync. Recommended for instant quarantine effect."
if _confirm "Configure direct FortiGate access?"; then
    _field "FortiGate — URL" \
        "The URL of the FortiGate firewall itself (not FortiManager)." \
        "Example: https://10.0.0.1"
    FGT_URL=$(_ask "FortiGate URL" "https://10.0.0.1")
    _field "FortiGate — Admin Username" \
        "The admin account on the FortiGate. Can be the same as FortiManager or separate."
    FGT_USERNAME=$(_ask "Username" "admin")
    _field "FortiGate — Admin Password" \
        "Password for the FortiGate admin account above. Input is hidden."
    FGT_PASSWORD=$(_ask_secret "Password")
else
    FGT_URL=""
    FGT_USERNAME="admin"
    FGT_PASSWORD=""
    _warn "Skipped — quarantine will rely on FortiManager sync only (slower)."
fi

# 9 ── TLS verification ────────────────────────────────────────────────────────
_field "TLS Certificate Verification" \
    "Should the tool verify the TLS certificate of FortiManager and FortiGate?" \
    "→ Yes: only if they use a certificate from a trusted CA.  → No: for self-signed certs (standard in OT labs)."
if _confirm "Verify TLS certificates?"; then
    TLS_VERIFY="true"
    _ok "TLS verification enabled."
else
    TLS_VERIFY="false"
    _warn "TLS verification disabled — self-signed certificates accepted."
fi

# 10 ── Syslog ─────────────────────────────────────────────────────────────────
_field "Syslog / SIEM Forwarding  (optional)" \
    "Send quarantine and release events to a central syslog server or SIEM in real time." \
    "Events are tagged 'ot-quarantine', facility LOCAL0, in key=value format."
SYSLOG_HOST=""
SYSLOG_PORT="514"
SYSLOG_PROTO="udp"
if _confirm "Forward audit events to a syslog server?"; then
    _field "Syslog — Server Address" \
        "IP address or hostname of your syslog server or SIEM collector."
    SYSLOG_HOST=$(_ask "Syslog server" "")
    _field "Syslog — Port" \
        "UDP/TCP port the syslog server listens on. Standard is 514."
    SYSLOG_PORT=$(_ask "Port" "514")
    _field "Syslog — Protocol" \
        "UDP is standard and works with all syslog servers. TCP gives reliable delivery but requires syslog-ng or rsyslog."
    PROTO_CHOICE=$(_choose "Protocol" "UDP — standard, works everywhere" "TCP — reliable delivery (syslog-ng / rsyslog)")
    [[ "$PROTO_CHOICE" == "2" ]] && SYSLOG_PROTO="tcp" || SYSLOG_PROTO="udp"
    _ok "Syslog configured: ${SYSLOG_HOST}:${SYSLOG_PORT}/${SYSLOG_PROTO^^}"
else
    _info "Syslog disabled — audit events written to local log file only."
fi

# ── Step 4: Write config ──────────────────────────────────────────────────────
_hdr "Step 4 — Writing config"

mkdir -p "$INSTALL_DIR/logs"
chown 1001:1001 "$INSTALL_DIR/logs" 2>/dev/null || true
CONFIG_FILE="$INSTALL_DIR/config.env"

cat > "$CONFIG_FILE" <<EOF
# ot-fortiquarantine — generated by install.sh on $(date +%Y-%m-%d)

OT_URL=${OT_URL}
OT_API_KEY=${OT_API_KEY}

FMG_URL=${FMG_URL}
FMG_USERNAME=${FMG_USERNAME}
FMG_PASSWORD=${FMG_PASSWORD}
FMG_ADOM=${FMG_ADOM}
FMG_QUARANTINE_GROUP=${FMG_QUARANTINE_GROUP}
FMG_AUTO_INSTALL=${FMG_AUTO_INSTALL}
FMG_DEVICE_NAME=

FGT_URL=${FGT_URL}
FGT_USERNAME=${FGT_USERNAME}
FGT_PASSWORD=${FGT_PASSWORD}

TLS_VERIFY=${TLS_VERIFY}
LOG_FILE=/app/logs/quarantine-audit.log

SYSLOG_HOST=${SYSLOG_HOST}
SYSLOG_PORT=${SYSLOG_PORT}
SYSLOG_PROTO=${SYSLOG_PROTO}
EOF

chmod 600 "$CONFIG_FILE"
_ok "Config written to $CONFIG_FILE"

# ── Step 5: docker-compose.yml ────────────────────────────────────────────────
_hdr "Step 5 — Docker Compose"

cat > "$INSTALL_DIR/docker-compose.yml" <<'EOF'
services:
  ot-quarantine:
    build: .
    image: ot-fortiquarantine:latest
    container_name: ot-quarantine
    stdin_open: true
    tty: true
    restart: unless-stopped
    volumes:
      - ./config.env:/app/.env:ro
      - ./logs:/app/logs
    network_mode: host
    entrypoint: ["sh", "-c", "echo 'ot-quarantine ready.' && tail -f /dev/null"]
EOF

_info "Building Docker image (this may take a minute)…"
cd "$INSTALL_DIR"
docker compose build 2>&1 | grep -v '^#' | sed 's/^/    /' || true
docker compose up -d
_ok "Container started."

# ── Step 6: ot-quarantine command ─────────────────────────────────────────────
_hdr "Step 6 — Installing command"

cat > "/usr/local/bin/$CMD_NAME" <<'EOF'
#!/usr/bin/env bash
# ot-quarantine wrapper — executes inside the Docker container
exec docker exec -it ot-quarantine python3 quarantine.py "$@"
EOF
chmod +x "/usr/local/bin/$CMD_NAME"
_ok "Command installed: /usr/local/bin/$CMD_NAME"

# ── Step 7: Systemd service ───────────────────────────────────────────────────
_hdr "Step 7 — Auto-start on reboot"

cat > "/etc/systemd/system/${SERVICE_NAME}.service" <<EOF
[Unit]
Description=OT FortiQuarantine
Requires=docker.service
After=docker.service network-online.target
Wants=network-online.target

[Service]
Type=oneshot
RemainAfterExit=yes
WorkingDirectory=${INSTALL_DIR}
ExecStart=/usr/bin/docker compose up -d
ExecStop=/usr/bin/docker compose down
TimeoutStartSec=300

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable "${SERVICE_NAME}.service"
_ok "Systemd service enabled — container will start automatically on reboot."

# ── Step 8: FortiManager setup ────────────────────────────────────────────────
_hdr "Step 8 — FortiManager setup"
echo
FM_CHOICE=$(_choose "Configure FortiManager now?" \
    "Full setup — create quarantine group + deny policies (recommended)" \
    "Group only — create address group, I'll add policies manually in FM" \
    "Skip — FortiManager is already configured")

case "$FM_CHOICE" in
    1)
        _info "Running full FortiManager setup…"
        docker exec ot-quarantine python3 quarantine.py --setup-fm
        ;;
    2)
        _info "Creating address group only…"
        docker exec ot-quarantine python3 quarantine.py --setup-fm --fm-setup=group
        ;;
    3)
        _info "Skipping FortiManager setup."
        ;;
esac

# ── Done ──────────────────────────────────────────────────────────────────────
echo
echo -e "${BOLD}${GRN}"
cat <<'DONE'
  ╔══════════════════════════════════════════════════════╗
  ║              Installation complete!                  ║
  ╚══════════════════════════════════════════════════════╝
DONE
echo -e "${R}"
echo "  Commands:"
echo -e "    ${BOLD}ot-quarantine${R}                   browse recent findings and quarantine"
echo -e "    ${BOLD}ot-quarantine --release${R}          browse quarantined devices and release"
echo -e "    ${BOLD}ot-quarantine --release <IP>${R}     release a specific IP"
echo -e "    ${BOLD}ot-quarantine <FINDING_ID>${R}       quarantine by finding ID"
echo -e "    ${BOLD}ot-quarantine --list-sites${R}       verify OT Security connection"
echo
echo "  Logs:    $INSTALL_DIR/logs/quarantine-audit.log"
echo "  Config:  $CONFIG_FILE"
echo
_warn "Remember to place the quarantine policies at the TOP of your FortiManager policy package."
echo
