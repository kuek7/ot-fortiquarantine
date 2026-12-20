#!/usr/bin/env bash
# Build release artefacts. Run from the project root on a Linux build machine.
#
#   bash build_installer.sh
#       → install-standalone.sh: installer with the source embedded. The target host
#         still needs internet for Docker and the python base image.
#
#   bash build_installer.sh --offline [--platform linux/amd64] [--skip-scan] [--allow-vulns]
#       → dist/ot-fortiquarantine-<version>-offline.tar.gz containing
#           install-standalone.sh            the installer
#           ot-fortiquarantine-image-<v>.tar.gz   the ready-built Docker image (docker save)
#           SHA256SUMS                       checksums, verified by the installer
#           MANIFEST.txt                     version, base-image digest, scan result
#         The target host needs Docker + the compose plugin, but no internet at all.
#
# The build machine needs internet (base image, Debian security updates) and Docker.
# If `trivy` is installed the image is scanned; HIGH/CRITICAL findings with an available
# fix abort the build unless --allow-vulns is given. --skip-scan skips the scan.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

OFFLINE=false; SKIP_SCAN=false; ALLOW_VULNS=false; PLATFORM="linux/amd64"
PYTHON_IMAGE="${PYTHON_IMAGE:-python:3.12-slim}"
while [[ $# -gt 0 ]]; do
    case "$1" in
        --offline)     OFFLINE=true ;;
        --skip-scan)   SKIP_SCAN=true ;;
        --allow-vulns) ALLOW_VULNS=true ;;
        --platform)    PLATFORM="$2"; shift ;;
        -h|--help)     sed -n '2,20p' "$0"; exit 0 ;;
        *) echo "Unknown option: $1" >&2; exit 1 ;;
    esac
    shift
done

VERSION="$(sed -n 's/^__version__ = "\(.*\)"/\1/p' lib/__init__.py)"
[[ -n "$VERSION" ]] || { echo "ERROR: could not read __version__ from lib/__init__.py" >&2; exit 1; }
echo "→  ot-fortiquarantine ${VERSION}"

# ── 1. Tests ──────────────────────────────────────────────────────────────────
if command -v python3 &>/dev/null; then
    echo "→  Running unit tests…"
    python3 -B -m unittest discover -s tests -t . -q || { echo "ERROR: tests failed — not building." >&2; exit 1; }
fi

# ── 2. install-standalone.sh (source embedded) ────────────────────────────────
OUT="$SCRIPT_DIR/install-standalone.sh"
TMP_TAR="$(mktemp /tmp/ot-src-XXXXXX.tar.gz)"
trap 'rm -f "$TMP_TAR"' EXIT

echo "→  Packing source files…"
tar -czf "$TMP_TAR" \
    --exclude='__pycache__' \
    --exclude='*.pyc' \
    quarantine.py \
    lib/ \
    Dockerfile \
    config.example.env \
    requirements.txt

B64="$(base64 -w0 < "$TMP_TAR" 2>/dev/null || base64 < "$TMP_TAR" | tr -d '\n')"
echo "→  Embedded tarball: ~$(( ${#B64} * 3 / 4 / 1024 )) KB"

# Pure bash/awk injection — no python3 needed on the build host for this step.
awk -v b64="$B64" '
    /^_EMBEDDED_SRC=""$/ { print "_EMBEDDED_SRC=\"" b64 "\""; found=1; next }
    { print }
    END { if (!found) exit 3 }
' install.sh > "$OUT" || { echo "ERROR: _EMBEDDED_SRC placeholder not found in install.sh" >&2; exit 1; }
chmod +x "$OUT"
bash -n "$OUT" || { echo "ERROR: generated installer has a syntax error" >&2; exit 1; }
echo "✓  install-standalone.sh ready  ($(( $(wc -c < "$OUT") / 1024 )) KB)"

if [[ "$OFFLINE" != "true" ]]; then
    echo
    echo "  Target host: sudo bash install-standalone.sh  (needs internet for Docker + base image)"
    echo "  For hosts without internet: bash build_installer.sh --offline"
    exit 0
fi

# ── 3. Offline bundle: build, scan, save ──────────────────────────────────────
command -v docker &>/dev/null || { echo "ERROR: --offline needs Docker on the build machine." >&2; exit 1; }

IMAGE="ot-fortiquarantine:${VERSION}"
BUNDLE_NAME="ot-fortiquarantine-${VERSION}-offline"
DIST="$SCRIPT_DIR/dist"
BUNDLE="$DIST/$BUNDLE_NAME"
IMAGE_TAR="ot-fortiquarantine-image-${VERSION}.tar.gz"
rm -rf "$BUNDLE"; mkdir -p "$BUNDLE"

echo "→  Building ${IMAGE} for ${PLATFORM} (base: ${PYTHON_IMAGE})…"
docker pull --platform "$PLATFORM" "$PYTHON_IMAGE" >/dev/null
BASE_DIGEST="$(docker image inspect --format '{{index .RepoDigests 0}}' "$PYTHON_IMAGE" 2>/dev/null || echo unknown)"
docker build --platform "$PLATFORM" \
    --build-arg PYTHON_IMAGE="$BASE_DIGEST" \
    --build-arg VERSION="$VERSION" \
    -t "$IMAGE" -t ot-fortiquarantine:latest .
echo "✓  Image built from ${BASE_DIGEST}"

SCAN_RESULT="not scanned"
if [[ "$SKIP_SCAN" == "true" ]]; then
    SCAN_RESULT="skipped (--skip-scan)"
elif command -v trivy &>/dev/null; then
    echo "→  Scanning image with trivy (HIGH/CRITICAL, fixable only)…"
    if trivy image --quiet --severity HIGH,CRITICAL --ignore-unfixed --exit-code 1 "$IMAGE" \
            | tee "$BUNDLE/vulnerability-scan.txt"; then
        SCAN_RESULT="trivy $(trivy --version 2>/dev/null | head -n1 | awk '{print $2}'): no fixable HIGH/CRITICAL findings"
    elif [[ "$ALLOW_VULNS" == "true" ]]; then
        SCAN_RESULT="trivy: fixable HIGH/CRITICAL findings present — accepted with --allow-vulns (see vulnerability-scan.txt)"
        echo "!  Vulnerabilities found — continuing because of --allow-vulns."
    else
        echo "ERROR: fixable HIGH/CRITICAL vulnerabilities found (see $BUNDLE/vulnerability-scan.txt)." >&2
        echo "       Rebuild later (base image updates usually fix them) or pass --allow-vulns." >&2
        exit 1
    fi
else
    echo "!  trivy not installed — image NOT scanned. Install trivy for release builds."
fi

echo "→  Saving image…"
docker save "$IMAGE" ot-fortiquarantine:latest | gzip -9 > "$BUNDLE/$IMAGE_TAR"
cp "$OUT" "$BUNDLE/install-standalone.sh"

cat > "$BUNDLE/MANIFEST.txt" <<EOF
ot-fortiquarantine ${VERSION} — offline bundle
Built:       $(date -u +%Y-%m-%dT%H:%M:%SZ) on $(uname -n)
Platform:    ${PLATFORM}
Base image:  ${BASE_DIGEST}
Image ID:    $(docker image inspect --format '{{.Id}}' "$IMAGE")
Scan:        ${SCAN_RESULT}
EOF

cat > "$BUNDLE/OFFLINE-INSTALL.txt" <<'EOF'
Offline installation
====================
Requirements on the target host: Docker Engine + Docker Compose plugin (from the OS
vendor's media or an internal repository). No internet access is needed.

  1. Copy this folder (or the .tar.gz) to the host and extract it.
  2. cd into the folder and run:   sudo bash install-standalone.sh
     The installer verifies SHA256SUMS, loads the bundled image and skips the build.
EOF

( cd "$BUNDLE" && sha256sum install-standalone.sh "$IMAGE_TAR" > SHA256SUMS )
tar -czf "$DIST/$BUNDLE_NAME.tar.gz" -C "$DIST" "$BUNDLE_NAME"
( cd "$DIST" && sha256sum "$BUNDLE_NAME.tar.gz" > "$BUNDLE_NAME.tar.gz.sha256" )

echo
echo "✓  Offline bundle: dist/$BUNDLE_NAME.tar.gz  ($(du -h "$DIST/$BUNDLE_NAME.tar.gz" | cut -f1))"
echo "   Checksum:       dist/$BUNDLE_NAME.tar.gz.sha256"
echo "   Scan:           $SCAN_RESULT"
