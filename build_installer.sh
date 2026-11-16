#!/usr/bin/env bash
# Builds a self-contained install-standalone.sh with the source code embedded.
# Run from the project root: bash build_installer.sh
# Output: install-standalone.sh  (single file, works with no internet / no git)
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

OUT="$SCRIPT_DIR/install-standalone.sh"
TMP_TAR="$(mktemp /tmp/ot-src-XXXXXX.tar.gz)"

echo "→  Packing source files…"
tar -czf "$TMP_TAR" \
    --exclude='__pycache__' \
    --exclude='*.pyc' \
    quarantine.py \
    lib/ \
    Dockerfile \
    config.example.env \
    requirements.txt

B64="$(base64 < "$TMP_TAR")"
rm -f "$TMP_TAR"

SIZE_KB=$(( ${#B64} * 3 / 4 / 1024 ))
echo "→  Embedded tarball: ~${SIZE_KB} KB (base64)"

echo "→  Injecting into install.sh → install-standalone.sh…"

TMP_B64="$(mktemp /tmp/ot-b64-XXXXXX)"
echo "$B64" > "$TMP_B64"

python3 - "$TMP_B64" "$OUT" <<'PYEOF'
import sys, re

b64_file = sys.argv[1]
out_path  = sys.argv[2]

with open(b64_file) as f:
    b64 = f.read().strip()

with open("install.sh") as f:
    src = f.read()

patched = re.sub(
    r'^_EMBEDDED_SRC=""$',
    f'_EMBEDDED_SRC="{b64}"',
    src,
    flags=re.MULTILINE,
)

if patched == src:
    print("ERROR: could not find _EMBEDDED_SRC placeholder in install.sh", file=sys.stderr)
    sys.exit(1)

with open(out_path, "w") as f:
    f.write(patched)

print(f"Written: {out_path}")
PYEOF

rm -f "$TMP_B64"

chmod +x "$OUT"

TOTAL_KB=$(( $(wc -c < "$OUT") / 1024 ))
echo "✓  install-standalone.sh ready  (${TOTAL_KB} KB)"
echo
echo "  Send this single file to a customer and they run:"
echo "    sudo bash install-standalone.sh"
echo "  No internet, no git, no extra files required."
