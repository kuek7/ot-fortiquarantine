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
    if [[ -n "${3:-}" ]]; then
        echo -e "  ${DIM}$3${R}"
    fi
}
# All input helpers store their result in _REPLY — no $() subshell needed.
# This avoids set -e / read interaction bugs that cause silent exits.
#
# Answers are read from the terminal (/dev/tty), not stdin: with the documented
# `curl … | sudo bash` install, stdin IS the script, so `read` would swallow
# the installer's own source lines instead of the user's answers.
if [[ -r /dev/tty ]] && { : </dev/tty; } 2>/dev/null; then
    _TTY=/dev/tty
else
    _TTY=/dev/stdin
fi
_REPLY=""
_ask() {
    local prompt="$1" default="${2:-}"
    local hint="${default:+  ${DIM}[${default}]${R}}"
    printf "${BOLD}  %s${R}%b: " "$prompt" "$hint"
    IFS= read -r _REPLY <"$_TTY" || _REPLY=""
    _REPLY="${_REPLY:-$default}"
}
_ask_secret() {
    local prompt="$1"
    printf "${BOLD}  %s${R}: " "$prompt"
    IFS= read -rs _REPLY <"$_TTY" || _REPLY=""
    echo
}
# Escape a string for use inside a JSON string literal (no python3 needed —
# minimal Oracle Linux / RHEL hosts don't ship it).
_json_esc() {
    local s="$1"
    s="${s//\\/\\\\}"; s="${s//\"/\\\"}"
    s="${s//$'\t'/\\t}"; s="${s//$'\r'/\\r}"; s="${s//$'\n'/\\n}"
    printf '%s' "$s"
}
# Single-quote a value for config.env. docker compose (v2) takes single-quoted
# env_file values literally — unquoted values would have '$' expanded and ' #'
# treated as a comment, silently corrupting passwords.
_env_quote() {
    printf "'%s'" "$1"
}
_no_squote() {
    # Values are single-quoted in config.env, so they cannot contain a single quote.
    if [[ "$1" == *"'"* ]]; then
        _warn "Single quotes (') are not supported in this value. Please use a different one."
        return 1
    fi
}
_choose() {
    # Sets _REPLY to the chosen index (1-based)
    local prompt="$1"; shift; local opts=("$@")
    echo -e "\n${BOLD}  $prompt${R}"
    for i in "${!opts[@]}"; do
        echo -e "    ${CYN}[$((i+1))]${R} ${opts[$i]}"
    done
    while true; do
        printf "${BOLD}  Choice [1]:${R} "
        IFS= read -r _REPLY <"$_TTY" || _REPLY=""
        _REPLY="${_REPLY:-1}"
        if [[ "$_REPLY" =~ ^[0-9]+$ ]] && (( _REPLY >= 1 && _REPLY <= ${#opts[@]} )); then
            return
        fi
        echo "  Please enter a number 1–${#opts[@]}."
    done
}
_confirm() {
    local ans
    printf "${BOLD}  %s [y/N]:${R} " "$1"
    IFS= read -r ans <"$_TTY" || ans=""
    [[ "${ans,,}" == "y" || "${ans,,}" == "yes" ]]
}

# ── Detect if running on the Tenable OT Security appliance (ICP) ─────────────
# Only a hint for the default URL — the user still confirms it.
# Match unit NAMES only (descriptions like "Tenable Nessus Agent" caused false hits),
# and use curl -f so any random web server on localhost:443 does not count.
ON_ICP=false
# Captured first: with pipefail, `… | grep -q` can report false on a match (SIGPIPE upstream).
_UNITS="$(systemctl list-units --type=service --state=active --no-legend --plain 2>/dev/null | awk '{print $1}' || true)"
if grep -qiE "ot-security|ot_security|^icp" <<<"$_UNITS"; then
    ON_ICP=true
elif curl -skf --max-time 2 https://localhost/api/v1/health &>/dev/null; then
    ON_ICP=true
fi

# ── Root check ────────────────────────────────────────────────────────────────
if [[ $EUID -ne 0 ]]; then
    _err "This installer must run as root (or with sudo)."
    echo "  Run:  sudo bash install.sh"
    exit 1
fi

clear 2>/dev/null || true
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
echo "    • Configure FortiManager (group + policies)"
echo

# ── Step 1: Docker ────────────────────────────────────────────────────────────
_hdr "Step 1 — Docker"

if command -v docker &>/dev/null && ! docker info &>/dev/null; then
    # Installed but stopped — start it instead of reinstalling over an existing setup.
    _info "Docker is installed but not running — starting it…"
    systemctl enable --now docker || { _err "Could not start Docker. Check: systemctl status docker"; exit 1; }
fi

if command -v docker &>/dev/null && docker info &>/dev/null; then
    _ok "Docker is installed and running ($(docker --version | cut -d' ' -f3 | tr -d ','))"
elif ! curl -s -o /dev/null --max-time 5 https://download.docker.com; then
    _err "Docker is not installed and download.docker.com is not reachable (offline host)."
    echo "  Install Docker Engine and the Docker Compose plugin from your OS vendor's media"
    echo "  or an internal repository, then run this installer again. Everything else —"
    echo "  including the application image in the offline bundle — needs no internet."
    exit 1
else
    _info "Docker not found — installing…"
    if command -v apt-get &>/dev/null; then
        apt-get update -qq
        apt-get install -y -qq ca-certificates curl gnupg
        install -m 0755 -d /etc/apt/keyrings
        curl -fsSL "https://download.docker.com/linux/$(. /etc/os-release && echo "$ID")/gpg" \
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
        # --allowerasing: RHEL/Oracle Linux 8 ship podman/runc, which conflict with containerd.io
        dnf install -y -q --allowerasing docker-ce docker-ce-cli containerd.io docker-compose-plugin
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

if ! docker compose version &>/dev/null; then
    _err "The Docker Compose plugin ('docker compose') is missing."
    echo "  Install it (package: docker-compose-plugin), then run this installer again."
    exit 1
fi

# ── Step 2: Source code ───────────────────────────────────────────────────────
_hdr "Step 2 — Source code"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# Offline bundle: a pre-built image next to the installer (see build_installer.sh --offline).
OFFLINE_IMAGE=""
for _img in "$SCRIPT_DIR"/ot-fortiquarantine-image-*.tar.gz; do
    [[ -f "$_img" ]] && OFFLINE_IMAGE="$_img"
done
if [[ -n "$OFFLINE_IMAGE" ]]; then
    _info "Offline bundle detected: $(basename "$OFFLINE_IMAGE")"
    if [[ -f "$SCRIPT_DIR/SHA256SUMS" ]]; then
        if (cd "$SCRIPT_DIR" && grep " $(basename "$OFFLINE_IMAGE")\$" SHA256SUMS | sha256sum -c --status -); then
            _ok "Image checksum verified."
        else
            _err "Checksum of $(basename "$OFFLINE_IMAGE") does NOT match SHA256SUMS — the file is damaged or was modified."
            exit 1
        fi
    else
        _warn "No SHA256SUMS next to the image — integrity cannot be verified."
        _confirm "Continue anyway?" || exit 1
    fi
fi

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
    rm -rf /tmp/ot-fortiquarantine-src   # a leftover from a previous run makes git clone fail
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
# Copy only what the container needs. Copying the whole directory also copied a
# developer's .env (live credentials), .venv, decks and scratch scripts into
# /opt — and failed outright when re-run from $INSTALL_DIR itself.
if [[ "$(cd "$SOURCE_DIR" && pwd -P)" != "$(cd "$INSTALL_DIR" && pwd -P)" ]]; then
    rm -rf "${INSTALL_DIR:?}/lib"
    cp -r "$SOURCE_DIR/quarantine.py" "$SOURCE_DIR/lib" "$SOURCE_DIR/Dockerfile" "$INSTALL_DIR/"
    for f in config.example.env requirements.txt README.md; do
        [[ -f "$SOURCE_DIR/$f" ]] && cp "$SOURCE_DIR/$f" "$INSTALL_DIR/"
    done
    find "$INSTALL_DIR/lib" -name '__pycache__' -type d -prune -exec rm -rf {} + 2>/dev/null || true
fi
_ok "Files installed to $INSTALL_DIR"

mkdir -p "$INSTALL_DIR/logs"
chown 1001:1001 "$INSTALL_DIR/logs" 2>/dev/null || true

# The image is prepared before the questions: the installer uses it to create the
# least-privilege API users (Python, no host dependencies, works offline).
cd "$INSTALL_DIR"
if [[ -n "$OFFLINE_IMAGE" ]]; then
    _info "Loading bundled Docker image (no internet needed)…"
    if ! docker load -i "$OFFLINE_IMAGE" >"$INSTALL_DIR/logs/docker-load.log" 2>&1; then
        _err "docker load failed. See $INSTALL_DIR/logs/docker-load.log"
        exit 1
    fi
    docker image inspect ot-fortiquarantine:latest &>/dev/null \
        || { _err "The bundle did not contain ot-fortiquarantine:latest."; exit 1; }
    _ok "Docker image loaded ($(docker image inspect --format '{{index .Config.Labels "org.opencontainers.image.version"}}' ot-fortiquarantine:latest 2>/dev/null || echo '?'))."
else
    _info "Building Docker image (this may take a minute)…"
    # BuildKit prefixes every line (errors included) with '#', so output is logged, not filtered.
    BUILD_LOG="$INSTALL_DIR/logs/docker-build.log"
    if ! docker build -t ot-fortiquarantine:latest "$INSTALL_DIR" >"$BUILD_LOG" 2>&1; then
        _err "Docker image build failed. Last lines of $BUILD_LOG:"
        tail -n 25 "$BUILD_LOG" | sed 's/^/    /'
        if ! curl -s -o /dev/null --max-time 5 https://registry-1.docker.io/v2/; then
            echo "    The host cannot reach Docker Hub. Use the offline bundle instead:"
            echo "    bash build_installer.sh --offline   (on a machine with internet)"
        fi
        exit 1
    fi
    _ok "Docker image built."
fi

# ── API user provisioning helpers ─────────────────────────────────────────────
# _provision fmg|fgt URL ADMIN_USER ADMIN_PASS ADOM_OR_VDOM
# Runs `quarantine.py --provision` in a throwaway container. The admin login is passed
# on stdin (never in arguments or environment, so not visible in ps / docker inspect)
# and is not stored. Sets PROV_KEY, PROV_WORKSPACE, PROV_HOST; returns 1 on failure.
PROV_KEY=""; PROV_WORKSPACE=""; PROV_HOST=""; PROV_USER=""
_provision() {
    local kind="$1" url="$2" user="$3" pass="$4" scope="$5" out line err_log
    PROV_KEY=""; PROV_WORKSPACE=""; PROV_HOST=""; PROV_USER=""
    err_log="$(mktemp)"
    _info "Creating the API user on the $([[ $kind == fmg ]] && echo FortiManager || echo FortiGate)…"
    if ! out=$(printf 'url=%s\nusername=%s\npassword=%s\nadom=%s\nvdom=%s\n' "$url" "$user" "$pass" "$scope" "$scope" \
            | docker run --rm -i --network host -e TLS_VERIFY=false \
                -v "$INSTALL_DIR/logs:/app/logs" ot-fortiquarantine:latest --provision "$kind" 2>"$err_log"); then
        _err "Could not create the API user: $(grep -m1 '^OTQ_ERROR=' <<< "$out" | cut -d= -f2-)"
        sed 's/^/    /' "$err_log" | tail -n 5
        rm -f "$err_log"
        return 1
    fi
    rm -f "$err_log"
    while IFS= read -r line; do
        case "$line" in
            OTQ_API_KEY=*)       PROV_KEY="${line#*=}" ;;
            OTQ_WORKSPACE=*)     PROV_WORKSPACE="${line#*=}" ;;
            OTQ_TRUSTED_HOST=*)  PROV_HOST="${line#*=}" ;;
            OTQ_USER=*)          PROV_USER="${line#*=}"; _ok "API user:     ${PROV_USER}" ;;
            OTQ_PROFILE=*)       _ok "Admin profile: ${line#*=}" ;;
            OTQ_RIGHT=*)         echo -e "      ${DIM}${line#*=}${R}" ;;
            OTQ_WARNING=*)       _warn "${line#*=}" ;;
        esac
    done <<< "$out"
    _ok "Trusted host: ${PROV_HOST} (the API user only works from this server)"
    PROV_MANUAL="$(grep '^OTQ_MANUAL=' <<< "$out" | cut -d= -f2- || true)"
    return 0
}

# FortiGate token prompt with verification. Sets FGT_API_KEY.
_ask_fgt_token() {
    _field "FortiGate — REST API Token" \
        "Token shown once when the REST API Admin was created. Input is hidden." \
        "FortiGate → System → Administrators → Create New → REST API Admin"
    while true; do
        _ask_secret "API token"; FGT_API_KEY="$_REPLY"
        [[ -z "$FGT_API_KEY" ]] && { _warn "Token cannot be empty."; continue; }
        _no_squote "$FGT_API_KEY" || continue
        _verify_fgt_token && break
    done
}

_verify_fgt_token() {
    _info "Verifying FortiGate token…"
    FGT_CODE=$(printf 'Authorization: Bearer %s\n' "$FGT_API_KEY" | curl -sk -o /dev/null -w "%{http_code}" --max-time 10 \
        -H @- "${FGT_URL}/api/v2/cmdb/firewall/addrgrp?format=name" 2>/dev/null || true)
    FGT_CODE="${FGT_CODE:-000}"
    if [[ "$FGT_CODE" == "200" ]]; then
        _ok "FortiGate token verified."
        return 0
    fi
    _warn "FortiGate returned HTTP ${FGT_CODE}. Check the URL, token, trusted hosts and admin profile."
    return 1
}

# FortiGate admin login (username + password), sets FGT_USERNAME / FGT_PASSWORD.
_ask_fgt_admin() {
    local hint="$1"
    _field "FortiGate — Admin Username" "$hint"
    while true; do
        _ask "Username" "admin"; FGT_USERNAME="$_REPLY"
        [[ -z "$FGT_USERNAME" ]] && { _warn "Username cannot be empty."; continue; }
        break
    done
    _field "FortiGate — Admin Password" "Input is hidden."
    while true; do
        _ask_secret "Password"; FGT_PASSWORD="$_REPLY"
        [[ -z "$FGT_PASSWORD" ]] && { _warn "Password cannot be empty."; continue; }
        _no_squote "$FGT_PASSWORD" || continue
        break
    done
}

# Full FortiGate authentication dialog. $1 = "allow-password" to offer stored admin login.
_fgt_auth() {
    local opts=("Create a dedicated API user for me  (recommended — uses an admin login once, not stored)"
                "I already have a REST API token")
    [[ "${1:-}" == "allow-password" ]] && opts+=("Admin username + password  (stored in config.env)")
    _field "FortiGate — Authentication" "How the tool logs in to the FortiGate."
    _choose "Authentication method:" "${opts[@]}"
    case "$_REPLY" in
        1)
            while true; do
                _ask_fgt_admin "A super_admin account, used ONCE to create a dedicated API user (address objects only, this server only). Not stored."
                if _provision fgt "$FGT_URL" "$FGT_USERNAME" "$FGT_PASSWORD" "root"; then
                    FGT_USERNAME=""; FGT_PASSWORD=""
                    FGT_API_KEY="$PROV_KEY"
                    if _verify_fgt_token; then return 0; fi
                    _warn "The new token does not work yet — enter it manually or retry."
                fi
                FGT_USERNAME=""; FGT_PASSWORD=""
                _choose "What now?" "Try again with another admin account" "Enter an existing REST API token"
                [[ "$_REPLY" == "2" ]] && { _ask_fgt_token; return 0; }
            done
            ;;
        2) _ask_fgt_token ;;
        3) _ask_fgt_admin "The admin account the tool will use on the firewall (stored in config.env)." ;;
    esac
}

# ── Step 3: Configuration ─────────────────────────────────────────────────────
_hdr "Step 3 — Configuration"
echo "  Answer each question — required fields are enforced."
echo "  Press Enter to accept the value shown in [brackets]."
echo "  The installer verifies each connection before moving on."

# ── Mode selection ────────────────────────────────────────────────────────────
echo
_choose "Fortinet integration mode:" \
    "FortiManager  — single pane of glass, multi-firewall / enterprise  (recommended)" \
    "FortiGate direct  — single firewall, no FortiManager"
MODE_CHOICE="$_REPLY"  # 1 = FMG, 2 = FGT
echo

# Shared defaults
FMG_URL=""; FMG_USERNAME=""; FMG_PASSWORD=""; FMG_API_KEY=""; FMG_ADOM="root"
FMG_QUARANTINE_GROUP="OT-Quarantine"; FMG_AUTO_INSTALL="false"; FMG_PUSH_MODE="fortimanager"
FMG_WORKSPACE="auto"; PROV_MANUAL=""; FMG_TARGETS=""
WATCH_ENABLED="false"; WATCH_MODE="approve"; WATCH_MIN_SEVERITY="High"; WATCH_WEBHOOK_URL=""
OT_SYSLOG_ENABLED="false"; OT_SYSLOG_APPROVE_PORT="5514"; OT_SYSLOG_AUTO_PORT="5515"
OT_SYSLOG_TLS="false"; OT_SYSLOG_TLS_CERT=""; OT_SYSLOG_TLS_KEY=""
FGT_URL=""; FGT_USERNAME=""; FGT_PASSWORD=""; FGT_API_KEY=""
PROTECTED_IPS=""

# ══════════════════════════════════════════════════════════════════════════════
# OT Security questions — identical for both modes
# ══════════════════════════════════════════════════════════════════════════════

# 1 ── OT Security URL ─────────────────────────────────────────────────────────
OT_URL_DEFAULT="https://10.0.0.222"
if [[ "$ON_ICP" == "true" ]]; then
    OT_URL_DEFAULT="https://localhost"
    _info "This looks like the Tenable OT Security appliance — suggesting https://localhost"
fi
_ask_ot_url() {
    _field "Tenable OT Security — Appliance URL  [1]" \
        "The URL of your Tenable OT Security appliance — the same address you open in a browser to log in." \
        "Example: https://10.0.0.222"
    while true; do
        _ask "Appliance URL" "$OT_URL_DEFAULT"; OT_URL="${_REPLY%/}"
        [[ -z "$OT_URL" ]] && { _warn "URL cannot be empty."; continue; }
        break
    done
}
_ask_ot_url

# 2 ── OT Security API key ─────────────────────────────────────────────────────
_field "Tenable OT Security — API Key  [2]" \
    "The API key the tool uses to query findings. Paste or type it — input is visible so you can verify it." \
    "Where to find it: OT Security web UI → Settings → API Keys → Create key"
while true; do
    _ask "API key" ""; OT_API_KEY="$_REPLY"
    OT_API_KEY="${OT_API_KEY//[[:space:]]/}"
    if [[ -z "$OT_API_KEY" ]]; then
        _warn "API key cannot be empty. Please try again."
        continue
    fi
    _no_squote "$OT_API_KEY" || continue
    _info "Verifying API key against ${OT_URL}…"
    # Header passed via stdin (-H @-) so the key does not show up in `ps` output.
    HTTP_CODE=$(printf 'X-APIKeys: key=%s\n' "$OT_API_KEY" | curl -sk -o /dev/null -w "%{http_code}" --max-time 5 \
        -X POST "${OT_URL}/graphql" \
        -H "Content-Type: application/json" \
        -H @- \
        -d '{"query":"{ policyFindings(first: 1) { nodes { id } } }"}' 2>/dev/null || true)
    HTTP_CODE="${HTTP_CODE:-000}"
    if [[ "$HTTP_CODE" == "200" ]]; then
        _ok "API key verified successfully."
        break
    elif [[ "$HTTP_CODE" == "401" || "$HTTP_CODE" == "403" ]]; then
        _warn "API key rejected (HTTP ${HTTP_CODE}). Please check and re-enter."
    elif [[ "$HTTP_CODE" == "000" ]]; then
        # Unreachable: the URL is the likely culprit — let the user fix it instead of
        # looping on the API key forever.
        _warn "Could not reach ${OT_URL} — check the URL or network."
        OT_URL_DEFAULT="$OT_URL"
        _ask_ot_url
    else
        _warn "Unexpected response (HTTP ${HTTP_CODE}). Re-enter to try again."
    fi
done

# ══════════════════════════════════════════════════════════════════════════════
if [[ "$MODE_CHOICE" == "1" ]]; then
# ── Mode 1: FortiManager ──────────────────────────────────────────────────────

# 3 ── FortiManager URL ────────────────────────────────────────────────────────
_field "FortiManager — URL  [3]" \
    "The URL of your FortiManager — the same address you open in a browser to log in." \
    "Example: https://10.0.0.200"
while true; do
    _ask "FortiManager URL" "https://10.0.0.200"; FMG_URL="${_REPLY%/}"
    if [[ -z "$FMG_URL" ]]; then _warn "FortiManager URL cannot be empty."; continue; fi
    _info "Checking FortiManager is reachable at ${FMG_URL}…"
    # curl already prints 000 on failure; `|| echo 000` used to make that "000000",
    # which counted as reachable. Only treat real HTTP status codes as success.
    HTTP_CODE=$(curl -sk -o /dev/null -w "%{http_code}" --max-time 5 \
        "${FMG_URL}/jsonrpc" 2>/dev/null || true)
    if [[ "$HTTP_CODE" =~ ^[1-5][0-9][0-9]$ ]]; then
        _ok "FortiManager is reachable."
        break
    fi
    _warn "Could not reach ${FMG_URL} — check the URL or network. Re-enter to try again."
done

# 4 ── FortiManager credentials ───────────────────────────────────────────────
FMG_SESSION=""; FMG_API_KEY=""; FMG_PROVISION="false"; FMG_WORKSPACE="auto"
_field "FortiManager — Authentication  [4]" \
    "How the tool logs in to FortiManager." \
    "API key = dedicated 'API user' with only the rights it needs (FortiManager 7.2.2+). Recommended."
_choose "Authentication method:" \
    "Create a dedicated API user for me  (recommended — uses an admin login once, not stored)" \
    "I already have an API key" \
    "Admin username + password  (stored in config.env; for FortiManager older than 7.2.2)"
FMG_AUTH_CHOICE="$_REPLY"

# Checks FMG_API_KEY against FortiManager; returns 0 if accepted.
_verify_fmg_key() {
    _info "Verifying FortiManager API key…"
    FMG_LOGIN_RESP=$(printf 'Authorization: Bearer %s\n' "$FMG_API_KEY" | curl -sk --max-time 10 \
        -X POST "${FMG_URL}/jsonrpc" -H "Content-Type: application/json" -H @- \
        -d '{"id":1,"method":"get","params":[{"url":"/sys/status"}]}' 2>/dev/null || true)
    if echo "$FMG_LOGIN_RESP" | grep -qE '"code": ?0[,}[:space:]]'; then
        _ok "FortiManager API key verified."
        return 0
    elif [[ -z "$FMG_LOGIN_RESP" ]]; then
        _warn "No response from FortiManager — check URL or network."
    else
        _warn "FortiManager rejected the key. Check the key, the API user's trusted hosts and JSON API access (Read-Write)."
    fi
    return 1
}

# Generates the API key of user $1 over SSH with the admin login already entered
# (FortiManager offers key generation only on its CLI/GUI, not through the JSON API).
# The password reaches ssh through SSH_ASKPASS — never on the command line. Sets FMG_API_KEY.
_fmg_generate_key() {
    local user="$1" host askpass known out key
    command -v ssh &>/dev/null || { _warn "No ssh client on this host — generate the key manually."; return 1; }
    host="${FMG_URL#*://}"; host="${host%%/*}"; host="${host%%:*}"
    askpass="$(mktemp)"; known="$(mktemp)"
    chmod 700 "$askpass"
    printf '#!/bin/sh\nprintf "%%s\\n" "$OTQ_SSH_PASS"\n' > "$askpass"
    _info "Generating the API key for '${user}' on FortiManager (SSH ${host})…"
    out=$(OTQ_SSH_PASS="$FMG_PASSWORD" SSH_ASKPASS="$askpass" SSH_ASKPASS_REQUIRE=force DISPLAY=none \
          timeout 40 ssh -T -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile="$known" \
              -o PubkeyAuthentication=no -o NumberOfPasswordPrompts=1 -o ConnectTimeout=10 \
              -o LogLevel=ERROR "${FMG_USERNAME}@${host}" "execute api-user generate-key ${user}" \
              </dev/null 2>&1 || true)
    rm -f "$askpass" "$known"
    key=$(grep -oE 'New API key: *[A-Za-z0-9]+' <<< "$out" | awk '{print $NF}' | head -n1)
    if [[ -z "$key" ]]; then
        _warn "Could not generate the key over SSH ($(tail -n1 <<< "$out" | tr -d '\r' | cut -c1-120))."
        echo "    SSH must be allowed for this admin on the FortiManager interface — or generate it manually."
        return 1
    fi
    FMG_API_KEY="$key"
    _ok "API key generated (FortiManager shows a key only once — it goes straight into config.env)."
    return 0
}

_ask_fmg_key() {
    _field "FortiManager — API Key  [5]" \
        "Key generated for the FortiManager API user. Input is hidden." \
        "Created with:  execute api-user generate-key <api-user-name>  (FortiManager CLI)"
    while true; do
        _ask_secret "API key"; FMG_API_KEY="$_REPLY"
        [[ -z "$FMG_API_KEY" ]] && { _warn "API key cannot be empty."; continue; }
        _no_squote "$FMG_API_KEY" || continue
        _verify_fmg_key && break
    done
}

_ask_fmg_admin() {
    _field "FortiManager — Admin Username  [5]" "$1"
    while true; do
        _ask "Username" "admin"; FMG_USERNAME="$_REPLY"
        [[ -z "$FMG_USERNAME" ]] && { _warn "Username cannot be empty."; continue; }
        break
    done

    _field "FortiManager — Admin Password  [5b]" \
        "Password for the FortiManager admin account above. Input is hidden."
    while true; do
        _ask_secret "Password"; FMG_PASSWORD="$_REPLY"
        if [[ -z "$FMG_PASSWORD" ]]; then _warn "Password cannot be empty."; continue; fi
        _no_squote "$FMG_PASSWORD" || continue
        _info "Verifying FortiManager credentials…"
        # Escaped in bash (python3 is often missing) and sent via stdin so the
        # password is neither broken by quotes nor visible in `ps`.
        FMG_LOGIN_BODY="{\"id\":1,\"method\":\"exec\",\"params\":[{\"url\":\"/sys/login/user\",\"data\":{\"user\":\"$(_json_esc "$FMG_USERNAME")\",\"passwd\":\"$(_json_esc "$FMG_PASSWORD")\"}}]}"
        FMG_LOGIN_RESP=$(printf '%s' "$FMG_LOGIN_BODY" | curl -sk --max-time 10 \
            -X POST "${FMG_URL}/jsonrpc" \
            -H "Content-Type: application/json" \
            --data-binary @- \
            2>/dev/null || true)
        if echo "$FMG_LOGIN_RESP" | grep -qE '"code": ?0[,}[:space:]]'; then
            _ok "FortiManager credentials verified."
            FMG_SESSION=$(echo "$FMG_LOGIN_RESP" | grep -oE '"session": ?"[^"]*"' | cut -d'"' -f4 || true)
            break
        elif echo "$FMG_LOGIN_RESP" | grep -qE '"code": ?-6'; then
            _warn "Login failed — invalid username or password. Please try again."
        elif [[ -z "$FMG_LOGIN_RESP" ]]; then
            _warn "No response from FortiManager — check URL or network."
        else
            _warn "Unexpected response from FortiManager. Check credentials and try again."
        fi
    done
}

case "$FMG_AUTH_CHOICE" in
    1) FMG_PROVISION="true"
       _ask_fmg_admin "An administrator allowed to manage admin accounts (e.g. 'admin'). Used ONCE to create the API user — not stored." ;;
    2) _ask_fmg_key ;;
    *) _ask_fmg_admin "The admin account the tool will use to manage address objects and push policies." ;;
esac

# 5 ── FortiManager ADOM ───────────────────────────────────────────────────────
_field "FortiManager — ADOM  [6]" \
    "Administrative Domain that manages your FortiGate(s). Most deployments use 'root'." \
    "Where to find it: in FortiManager, the ADOM name appears in the top-left dropdown menu."
while true; do
    _ask "ADOM name" "root"; FMG_ADOM="$_REPLY"
    [[ -z "$FMG_ADOM" ]] && { _warn "ADOM name cannot be empty."; continue; }
    break
done

# 5b ── Create the least-privilege API user ────────────────────────────────────
if [[ "$FMG_PROVISION" == "true" ]]; then
    # Close the session opened while verifying the admin login; it is not needed any more.
    if [[ -n "$FMG_SESSION" ]]; then
        curl -sk --max-time 5 -X POST "${FMG_URL}/jsonrpc" -H "Content-Type: application/json" \
            -d "{\"id\":3,\"method\":\"exec\",\"params\":[{\"url\":\"/sys/logout\"}],\"session\":\"${FMG_SESSION}\"}" \
            &>/dev/null || true
        FMG_SESSION=""
    fi
    if _provision fmg "$FMG_URL" "$FMG_USERNAME" "$FMG_PASSWORD" "$FMG_ADOM"; then
        [[ -n "$PROV_WORKSPACE" ]] && FMG_WORKSPACE="$PROV_WORKSPACE"
        if ! { _fmg_generate_key "${PROV_USER:-ot-quarantine-api}" && _verify_fmg_key; }; then
            FMG_API_KEY=""
            echo
            echo -e "  ${BOLD}Generate the API key on FortiManager${R} (FortiManager only shows a key once,"
            echo -e "  so it cannot be read back through the API):"
            while IFS= read -r step; do echo -e "    ${CYN}${step}${R}"; done <<< "$PROV_MANUAL"
            _ask_fmg_key
        fi
        FMG_USERNAME=""; FMG_PASSWORD=""          # the admin login is not kept
        _ok "The admin password is not stored — config.env only holds the API key."
    else
        _choose "How should the tool log in instead?" \
            "Enter an existing API key" \
            "Use this admin username + password  (stored in config.env)"
        if [[ "$_REPLY" == "1" ]]; then
            _ask_fmg_key; FMG_USERNAME=""; FMG_PASSWORD=""
        fi
    fi
fi

# 5c ── Check the API key can really reach the ADOM's objects ──────────────────
# /sys/status succeeds with almost any rights; reading the ADOM's address groups proves
# the profile covers what quarantining needs (e.g. 'adom-policy-packages' on FMG 7.x/8.0).
if [[ -n "$FMG_API_KEY" ]]; then
    _info "Checking the API user's rights in ADOM '${FMG_ADOM}'…"
    PERM_RESP=$(printf 'Authorization: Bearer %s\n' "$FMG_API_KEY" | curl -sk --max-time 10 \
        -X POST "${FMG_URL}/jsonrpc" -H "Content-Type: application/json" -H @- \
        -d "{\"id\":4,\"method\":\"get\",\"params\":[{\"url\":\"/pm/config/adom/$(_json_esc "$FMG_ADOM")/obj/firewall/addrgrp\",\"fields\":[\"name\"]}]}" \
        2>/dev/null || true)
    if echo "$PERM_RESP" | grep -qE '"code": ?0[,}[:space:]]'; then
        _ok "API user can read and manage objects in ADOM '${FMG_ADOM}'."
    elif echo "$PERM_RESP" | grep -qE '"code": ?-11'; then
        _warn "The API user has NO permission for objects in ADOM '${FMG_ADOM}'."
        echo "    Give its admin profile 'Policy Packages & Objects' read-write (adom-policy-packages),"
        echo "    and make sure the user is allowed in this ADOM — or re-run the installer and let it create the user."
    else
        _warn "Could not verify the API user's object rights (unexpected answer) — check after installation."
    fi
fi

# 6 ── Which FortiGates get the quarantine ────────────────────────────────────
_field "FortiManager — Firewalls  [7]" \
    "The tool installs to every FortiGate whose policy package contains the quarantine rules." \
    "Step 8 puts the rules (a policy block) into the packages you choose — no device names to type."

if [[ -n "$FMG_SESSION" || -n "$FMG_API_KEY" ]]; then
    _info "Reading policy packages and their installation targets…"
    ADOM_ESC="$(_json_esc "$FMG_ADOM")"
    PKG_BODY="{\"id\":2,\"method\":\"get\",\"params\":[{\"url\":\"/pm/pkg/adom/${ADOM_ESC}\"}]"
    if [[ -n "$FMG_API_KEY" ]]; then
        PKG_RESP=$(printf 'Authorization: Bearer %s\n' "$FMG_API_KEY" | curl -sk --max-time 10 \
            -X POST "${FMG_URL}/jsonrpc" -H "Content-Type: application/json" -H @- \
            -d "${PKG_BODY}}" 2>/dev/null || true)
    else
        PKG_RESP=$(curl -sk --max-time 10 -X POST "${FMG_URL}/jsonrpc" -H "Content-Type: application/json" \
            -d "${PKG_BODY},\"session\":\"${FMG_SESSION}\"}" 2>/dev/null || true)
        # Log the installer's session out again — leftover admin sessions count
        # against FortiManager's session limit.
        curl -sk --max-time 5 -X POST "${FMG_URL}/jsonrpc" -H "Content-Type: application/json" \
            -d "{\"id\":3,\"method\":\"exec\",\"params\":[{\"url\":\"/sys/logout\"}],\"session\":\"${FMG_SESSION}\"}" \
            &>/dev/null || true
        FMG_SESSION=""
    fi
    # Installation targets look like {"name": "FGT", "vdom": "root"} — a hint list, no jq needed.
    TARGET_LIST=$(echo "$PKG_RESP" | grep -oE '\{ ?"name": ?"[^"]+", ?"vdom": ?"[^"]+" ?\}' \
        | sed -E 's/.*"name": ?"([^"]+)", ?"vdom": ?"([^"]+)".*/\1 \/ \2/' | sort -u || true)
    if [[ -n "$TARGET_LIST" ]]; then
        echo "  FortiGates with a policy package in ADOM '${FMG_ADOM}' (device / VDOM):"
        while IFS= read -r t; do echo -e "    ${CYN}•${R} $t"; done <<< "$TARGET_LIST"
    else
        _warn "No policy package is assigned to a FortiGate yet (or the list could not be read)."
        echo "    Assign a package to your FortiGate(s) in FortiManager before Step 8."
    fi
fi
_choose "Which FortiGates should receive quarantines?" \
    "Every FortiGate whose package contains the quarantine rules  (recommended)" \
    "Only the FortiGates I list"
if [[ "$_REPLY" == "2" ]]; then
    while true; do
        _ask "FortiGates (device or device/vdom, comma separated)" ""; FMG_TARGETS="$_REPLY"
        [[ -z "$FMG_TARGETS" ]] && { _warn "Enter at least one FortiGate."; continue; }
        break
    done
    _ok "Quarantines go to: ${FMG_TARGETS}"
else
    _ok "Quarantines go to every FortiGate whose package has the rules (check later: ot-quarantine --targets)."
fi

# 7 ── Quarantine group ────────────────────────────────────────────────────────
_field "FortiManager — Quarantine Group Name  [8]" \
    "Name of the address group in FortiManager that holds quarantined devices." \
    "The installer creates this group and the quarantine rules automatically in Step 8."
while true; do
    _ask "Group name" "OT-Quarantine"; FMG_QUARANTINE_GROUP="$_REPLY"
    [[ -z "$FMG_QUARANTINE_GROUP" ]] && { _warn "Group name cannot be empty."; continue; }
    break
done

# 8 ── Push method ─────────────────────────────────────────────────────────────
_field "FortiManager — How changes reach the FortiGate  [9]" \
    "A FortiManager install pushes EVERYTHING pending for the device, not only the quarantine." \
    "'Direct' updates FortiManager and sends only the quarantine objects to the FortiGate API."
_choose "Push method:" \
    "FortiManager install — held automatically if other changes are pending  (recommended with several FortiGates)" \
    "Direct to FortiGate — only the quarantine objects, needs a FortiGate API token  (recommended for one FortiGate)" \
    "No automatic push — I install from FortiManager myself"
case "$_REPLY" in
    1) FMG_AUTO_INSTALL="true"; FMG_PUSH_MODE="fortimanager"; _ok "Push via FortiManager install (guarded)." ;;
    3) FMG_AUTO_INSTALL="false"; FMG_PUSH_MODE="fortimanager"
       _warn "No automatic push — quarantines are only active after you install from FortiManager." ;;
    2)
        FMG_AUTO_INSTALL="true"; FMG_PUSH_MODE="direct"
        _field "FortiGate — URL" \
            "The FortiGate managed by this FortiManager (same address you open in a browser)."
        while true; do
            _ask "FortiGate URL" "https://10.0.0.1"; FGT_URL="${_REPLY%/}"
            [[ -z "$FGT_URL" ]] && { _warn "FortiGate URL cannot be empty."; continue; }
            break
        done
        _fgt_auth            # API user (created or existing) — direct push needs a token
        _ok "Direct push enabled."
        ;;
esac

else
# ── Mode 2: FortiGate direct ──────────────────────────────────────────────────

# 3 ── FortiGate URL ───────────────────────────────────────────────────────────
_field "FortiGate — URL  [3]" \
    "The URL of your FortiGate firewall — the same address you open in a browser to log in." \
    "Example: https://10.0.0.1"
while true; do
    _ask "FortiGate URL" "https://10.0.0.1"; FGT_URL="${_REPLY%/}"
    if [[ -z "$FGT_URL" ]]; then _warn "FortiGate URL cannot be empty."; continue; fi
    _info "Checking FortiGate is reachable at ${FGT_URL}…"
    HTTP_CODE=$(curl -sk -o /dev/null -w "%{http_code}" --max-time 5 \
        "${FGT_URL}/" 2>/dev/null || true)
    if [[ "$HTTP_CODE" =~ ^[1-5][0-9][0-9]$ ]]; then
        _ok "FortiGate is reachable."
        break
    fi
    _warn "Could not reach ${FGT_URL} — check the URL or network. Re-enter to try again."
done

# 4 ── FortiGate credentials ───────────────────────────────────────────────────
_fgt_auth allow-password

# 5 ── Quarantine group ────────────────────────────────────────────────────────
_field "FortiGate — Quarantine Group Name  [6]" \
    "Name of the address group the tool will create and manage on the FortiGate." \
    "You will add firewall deny policies referencing this group in Step 8."
while true; do
    _ask "Group name" "OT-Quarantine"; FMG_QUARANTINE_GROUP="$_REPLY"
    [[ -z "$FMG_QUARANTINE_GROUP" ]] && { _warn "Group name cannot be empty."; continue; }
    break
done

fi  # end mode branch

# ── TLS verification ──────────────────────────────────────────────────────────
_field "TLS Certificate Verification" \
    "Should the tool verify TLS certificates of FortiManager and FortiGate?" \
    "→ Yes: only if they use a certificate from a trusted CA.  → No: for self-signed certs (standard in OT labs)."
if _confirm "Verify TLS certificates?"; then
    TLS_VERIFY="true"
    _ok "TLS verification enabled."
else
    TLS_VERIFY="false"
    _warn "TLS verification disabled — self-signed certificates accepted."
fi

# ── Protected assets ──────────────────────────────────────────────────────────
_field "Protected Assets  (optional)" \
    "IPs or ranges that must NEVER be quarantined — e.g. safety PLCs, historian, domain controllers." \
    "Comma separated, CIDR allowed: 10.0.0.5, 10.0.10.0/24. OT Security / FortiManager / FortiGate are always protected."
_ask "Protected IPs" ""; PROTECTED_IPS="$_REPLY"

# ── Automation ────────────────────────────────────────────────────────────────
_field "Automation  (optional)" \
    "Let the tool react to new policy violations in Tenable OT Security by itself." \
    "Syslog: you decide per policy in Tenable OT by adding the tool's syslog server as an action."
_choose "How should the tool learn about new policy violations?" \
    "Syslog from Tenable OT — chosen per policy, instant  (recommended)" \
    "Polling — check Tenable OT every minute, filtered by severity" \
    "No automation — I quarantine manually"
case "$_REPLY" in
    1)
        OT_SYSLOG_ENABLED="true"
        echo "  The tool listens on two TCP ports. Step 8 creates a matching syslog server for each in Tenable OT:"
        echo -e "    ${CYN}•${R} approval port        — violations wait for: ot-quarantine --approve <ID>"
        echo -e "    ${CYN}•${R} auto-quarantine port — violations are quarantined automatically"
        echo -e "      ${DIM}(max 3 per hour, never for assets with criticality High; protected IPs are never touched)${R}"
        _ask "Approval port" "5514"; OT_SYSLOG_APPROVE_PORT="$_REPLY"
        _ask "Auto-quarantine port (0 = off)" "5515"; OT_SYSLOG_AUTO_PORT="$_REPLY"
        echo "  TLS encrypts the events and lets Tenable OT verify it is really talking to this server."
        printf "${BOLD}  %s [Y/n]:${R} " "Encrypt syslog with TLS? (recommended)"
        IFS= read -r _ans <"$_TTY" || _ans=""
        if [[ "${_ans,,}" == "n" || "${_ans,,}" == "no" ]]; then
            _warn "Syslog without TLS — events cross the network unencrypted."
        elif ! command -v openssl &>/dev/null; then
            _warn "openssl is not installed — syslog stays unencrypted (install openssl and re-run to enable TLS)."
        else
            OT_SYSLOG_TLS="true"
            _ok "TLS on — a certificate for this server is created in Step 4 and handed to Tenable OT in Step 8."
        fi
        if command -v ufw &>/dev/null && ufw status 2>/dev/null | grep -q "Status: active"; then
            _warn "ufw is active — allow the ports from Tenable OT, e.g.: ufw allow from <OT-IP> to any port ${OT_SYSLOG_APPROVE_PORT} proto tcp"
        fi
        _ok "Syslog trigger enabled (ports ${OT_SYSLOG_APPROVE_PORT} / ${OT_SYSLOG_AUTO_PORT})."
        ;;
    2)
        WATCH_ENABLED="true"
        _choose "What should happen with a matching finding?" \
            "Queue it for approval  (recommended)" \
            "Quarantine automatically  (max 3/hour, never for High-criticality assets)" \
            "Only notify"
        case "$_REPLY" in 2) WATCH_MODE="auto" ;; 3) WATCH_MODE="notify" ;; *) WATCH_MODE="approve" ;; esac
        _choose "Minimum severity:" "High  (recommended)" "Critical only" "Medium and above"
        case "$_REPLY" in 2) WATCH_MIN_SEVERITY="Critical" ;; 3) WATCH_MIN_SEVERITY="Medium" ;; *) WATCH_MIN_SEVERITY="High" ;; esac
        _ok "Polling enabled (${WATCH_MODE}, severity ≥ ${WATCH_MIN_SEVERITY})."
        ;;
    *)
        _info "No automation — enable later with OT_SYSLOG_ENABLED=true or WATCH_ENABLED=true in config.env."
        ;;
esac
if [[ "$OT_SYSLOG_ENABLED" == "true" || "$WATCH_ENABLED" == "true" ]]; then
    _field "Notification Webhook  (optional)" \
        "Slack / Mattermost / Teams incoming-webhook URL for approval requests and auto-quarantines." \
        "Empty = audit log / syslog only. E-mail (SMTP_*) can be set later in config.env."
    _ask "Webhook URL" ""; WATCH_WEBHOOK_URL="$_REPLY"
fi

# ── Syslog ────────────────────────────────────────────────────────────────────
_field "Syslog / SIEM Forwarding  (optional)" \
    "Send quarantine and release events to a central syslog server or SIEM in real time." \
    "Events are tagged 'ot-quarantine', facility LOCAL0, in key=value format."
SYSLOG_HOST=""
SYSLOG_PORT="514"
SYSLOG_PROTO="udp"
if _confirm "Forward audit events to a syslog server?"; then
    _field "Syslog — Server Address" \
        "IP address or hostname of your syslog server or SIEM collector."
    _ask "Syslog server" ""; SYSLOG_HOST="$_REPLY"
    _field "Syslog — Port" \
        "UDP/TCP port the syslog server listens on. Standard is 514."
    _ask "Port" "514"; SYSLOG_PORT="$_REPLY"
    _field "Syslog — Protocol" \
        "UDP is standard and works with all syslog servers. TCP gives reliable delivery but requires syslog-ng or rsyslog."
    _choose "Protocol" "UDP — standard, works everywhere" "TCP — reliable delivery (syslog-ng / rsyslog)"
    [[ "$_REPLY" == "2" ]] && SYSLOG_PROTO="tcp" || SYSLOG_PROTO="udp"
    _ok "Syslog configured: ${SYSLOG_HOST}:${SYSLOG_PORT}/${SYSLOG_PROTO^^}"
else
    _info "Syslog disabled — audit events written to local log file only."
fi

# ── Step 4: Write config ──────────────────────────────────────────────────────
_hdr "Step 4 — Writing config"

mkdir -p "$INSTALL_DIR/logs"
chown 1001:1001 "$INSTALL_DIR/logs" 2>/dev/null || true
CONFIG_FILE="$INSTALL_DIR/config.env"
mkdir -p "$INSTALL_DIR/certs"
chown 1001:1001 "$INSTALL_DIR/certs" 2>/dev/null || true
chmod 750 "$INSTALL_DIR/certs"

# Self-signed certificate for the syslog TLS listener. Tenable OT gets it as CA certificate
# (Step 8) and verifies it on every connection. Reused on re-install while this host's IP
# is still in it; otherwise replaced (re-run Step 8 / --setup-ot-syslog to hand it over).
if [[ "$OT_SYSLOG_TLS" == "true" ]]; then
    OT_HOST="${OT_URL#*://}"; OT_HOST="${OT_HOST%%/*}"; OT_HOST="${OT_HOST%%:*}"
    SYSLOG_IP="$(ip route get "$OT_HOST" 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="src") {print $(i+1); exit}}')"
    SYSLOG_IP="${SYSLOG_IP:-$(hostname -I | awk '{print $1}')}"
    CRT="$INSTALL_DIR/certs/syslog.crt"; KEY="$INSTALL_DIR/certs/syslog.key"
    if [[ -s "$CRT" && -s "$KEY" ]] && openssl x509 -in "$CRT" -noout -ext subjectAltName 2>/dev/null | grep -q "IP Address:${SYSLOG_IP}\b" \
            && openssl x509 -in "$CRT" -noout -checkend $((30*86400)) &>/dev/null; then
        _ok "Syslog TLS certificate kept ($CRT)."
    else
        _info "Creating the syslog TLS certificate for ${SYSLOG_IP}…"
        ( umask 077
          openssl req -x509 -newkey rsa:3072 -sha256 -nodes -days 1825 \
              -keyout "$KEY" -out "$CRT" -subj "/CN=ot-fortiquarantine syslog" \
              -addext "subjectAltName=IP:${SYSLOG_IP},DNS:$(hostname)" \
              -addext "basicConstraints=critical,CA:TRUE" \
              -addext "keyUsage=critical,digitalSignature,keyEncipherment,keyCertSign" \
              -addext "extendedKeyUsage=serverAuth" &>/dev/null ) \
            || { _err "Could not create the TLS certificate."; exit 1; }
        _ok "Certificate created: $CRT (valid 5 years, $(openssl x509 -in "$CRT" -noout -fingerprint -sha256 | cut -d= -f2 | cut -c1-23)…)"
    fi
    chown 1001:1001 "$CRT" "$KEY" 2>/dev/null || true
    chmod 644 "$CRT"; chmod 600 "$KEY"
    OT_SYSLOG_TLS_CERT="/app/certs/syslog.crt"; OT_SYSLOG_TLS_KEY="/app/certs/syslog.key"
fi

# Create with restrictive permissions BEFORE writing secrets into it.
( umask 077; : > "$CONFIG_FILE" )
chown root:docker "$CONFIG_FILE" 2>/dev/null || true
chmod 640 "$CONFIG_FILE"

# Values are single-quoted (see _env_quote): passwords containing $, # or spaces
# would otherwise be mangled by docker compose's env_file parser.
{
    echo "# ot-fortiquarantine — generated by install.sh on $(date +%Y-%m-%d)"
    echo
    for _k in OT_URL OT_API_KEY "" \
              FMG_URL FMG_API_KEY FMG_USERNAME FMG_PASSWORD FMG_ADOM FMG_QUARANTINE_GROUP \
              FMG_AUTO_INSTALL FMG_PUSH_MODE FMG_WORKSPACE FMG_TARGETS "" \
              FGT_URL FGT_API_KEY FGT_USERNAME FGT_PASSWORD "" \
              PROTECTED_IPS "" \
              OT_SYSLOG_ENABLED OT_SYSLOG_APPROVE_PORT OT_SYSLOG_AUTO_PORT OT_SYSLOG_TLS_CERT OT_SYSLOG_TLS_KEY "" \
              WATCH_ENABLED WATCH_MODE WATCH_MIN_SEVERITY WATCH_WEBHOOK_URL "" \
              TLS_VERIFY "" \
              SYSLOG_HOST SYSLOG_PORT SYSLOG_PROTO; do
        if [[ -z "$_k" ]]; then echo; continue; fi
        echo "${_k}=$(_env_quote "${!_k}")"
    done
    echo "LOG_FILE='/app/logs/quarantine-audit.log'"
} > "$CONFIG_FILE"
_ok "Config written to $CONFIG_FILE"

# ── Step 5: docker-compose.yml ────────────────────────────────────────────────
_hdr "Step 5 — Docker Compose"

# With an offline bundle the image is loaded, not built — no 'build:' so compose never
# tries to pull the python base image from the internet.
if [[ -n "$OFFLINE_IMAGE" ]]; then COMPOSE_BUILD=""; else COMPOSE_BUILD="    build: ."; fi
cat > "$INSTALL_DIR/docker-compose.yml" <<EOF
services:
  ot-quarantine:
${COMPOSE_BUILD}
    image: ot-fortiquarantine:latest
    container_name: ot-quarantine
    stdin_open: true
    tty: true
    restart: unless-stopped
    env_file:
      - ./config.env
    volumes:
      - ./logs:/app/logs
      - ./certs:/app/certs:ro
    network_mode: host
    # Runs the syslog trigger / watcher when enabled, otherwise idles for docker-exec use.
    command: ["--service"]
EOF

cd "$INSTALL_DIR"   # image was built / loaded in Step 2
# --force-recreate so a re-install picks up the new config.env.
docker compose up -d --force-recreate
_ok "Container started."

# ── Step 6: ot-quarantine command ─────────────────────────────────────────────
_hdr "Step 6 — Installing command"

cat > "/usr/local/bin/$CMD_NAME" <<'EOF'
#!/usr/bin/env bash
[ -t 0 ] && IT="-it" || IT="-i"
# OT_ACTOR records the real operator in the audit log (inside the container everyone is 'otq').
exec docker exec $IT -e OT_ACTOR="${SUDO_USER:-${USER:-unknown}}" ot-quarantine python3 quarantine.py "$@"
EOF
chmod 755 "/usr/local/bin/$CMD_NAME"
_ok "Command installed: /usr/local/bin/$CMD_NAME"

# ── Step 7: Systemd service ───────────────────────────────────────────────────
_hdr "Step 7 — Auto-start on reboot"

DOCKER_BIN="$(command -v docker)"   # not always /usr/bin/docker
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
ExecStart=${DOCKER_BIN} compose up -d
ExecStop=${DOCKER_BIN} compose down
TimeoutStartSec=300

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable "${SERVICE_NAME}.service"
_ok "Systemd service enabled — container will start automatically on reboot."

# ── Step 8: Fortinet setup ────────────────────────────────────────────────────
_hdr "Step 8 — Fortinet setup"
echo

if [[ "$MODE_CHOICE" == "1" ]]; then
    # FortiManager mode
    [ -t 0 ] && EXEC_IT="-it" || EXEC_IT="-i"
    _choose "Configure FortiManager now?" \
        "Full setup — quarantine group + rules as a policy block in the packages you pick (recommended)" \
        "Group only — create address group, I'll add the rules manually in FM" \
        "Skip — FortiManager is already configured"
    FM_CHOICE="$_REPLY"

    case "$FM_CHOICE" in
        1)
            _info "Running full FortiManager setup…"
            docker exec $EXEC_IT ot-quarantine python3 quarantine.py --setup-fm \
                || _warn "FortiManager setup failed — run 'ot-quarantine --setup-fm' manually."
            docker exec ot-quarantine python3 quarantine.py --targets || true
            ;;
        2)
            _info "Creating address group only…"
            docker exec ot-quarantine python3 quarantine.py --setup-fm --fm-setup=group \
                || _warn "FortiManager setup failed — run 'ot-quarantine --setup-fm --fm-setup=group' manually."
            ;;
        3)
            _info "Skipping FortiManager setup."
            ;;
    esac
    if [[ "$OT_SYSLOG_ENABLED" == "true" ]]; then
        echo
        _info "Creating the tool's syslog servers in Tenable OT…"
        docker exec ot-quarantine python3 quarantine.py --setup-ot-syslog --test \
            || _warn "Could not create them — run 'ot-quarantine --setup-ot-syslog --test' later."
    fi
else
    # FortiGate-direct mode
    _info "Creating address group on FortiGate…"
    docker exec ot-quarantine python3 quarantine.py --setup-fw \
        || _warn "FortiGate setup failed — run 'ot-quarantine --setup-fw' manually."
    echo
    _warn "Next steps in FortiGate:"
    _warn "  1. Create a firewall policy DENYING traffic from '${FMG_QUARANTINE_GROUP}' (outbound)"
    _warn "  2. Create a firewall policy DENYING traffic to '${FMG_QUARANTINE_GROUP}' (inbound)"
    _warn "  3. Place both policies at the TOP of the firewall policy list"
fi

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
if [[ "$MODE_CHOICE" == "1" ]]; then
    echo -e "    ${BOLD}ot-quarantine --targets${R}          FortiGates that receive quarantines"
fi
if [[ "$WATCH_ENABLED" == "true" || "$OT_SYSLOG_ENABLED" == "true" ]]; then
    echo -e "    ${BOLD}ot-quarantine --pending${R}          quarantines waiting for approval"
    echo -e "    ${BOLD}ot-quarantine --approve <ID>${R}     approve one  (--reject <ID> to decline)"
    echo -e "    ${BOLD}docker logs -f ot-quarantine${R}     follow the automation"
fi
echo
echo "  Logs:    $INSTALL_DIR/logs/quarantine-audit.log"
echo "  Config:  $CONFIG_FILE"
echo
if [[ "$MODE_CHOICE" == "1" ]]; then
    _warn "Install the selected policy packages once in FortiManager so the quarantine rules are active."
    [[ "$OT_SYSLOG_ENABLED" == "true" ]] && \
        _warn "In Tenable OT, add 'ot-fortiquarantine (approval)' or '(auto-quarantine)' as syslog action to each policy to automate."
else
    _warn "Remember to place the quarantine deny policies at the TOP of the FortiGate policy list."
fi
echo
