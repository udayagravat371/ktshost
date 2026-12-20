#!/usr/bin/env bash
set -euo pipefail

# Build a Debian/Ubuntu .deb package for ktsssh (provides /usr/bin/kts, /usr/bin/ktsssh, /usr/bin/termshare).
# Usage: ./packaging/build-deb.sh <version> <amd64|arm64> <binary-path> <out-dir>

if [[ $# -ne 4 ]]; then
  echo "Usage: $0 <version> <amd64|arm64> <binary-path> <out-dir>" >&2
  exit 1
fi

RAW_VERSION="$1"
VERSION="${RAW_VERSION#v}"
ARCH="$2"
BIN_PATH="$3"
OUT_DIR="$4"

case "$ARCH" in
  amd64|arm64) ;;
  *)
    echo "Unsupported Debian arch: $ARCH (expected amd64 or arm64)" >&2
    exit 1
    ;;
esac

if [[ ! -f "$BIN_PATH" ]]; then
  echo "Binary not found: $BIN_PATH" >&2
  exit 1
fi

STAGE="$(mktemp -d)"
trap 'rm -rf "$STAGE"' EXIT

mkdir -p "${STAGE}/DEBIAN" "${STAGE}/usr/bin" "$OUT_DIR"
chmod 0755 "$STAGE" "${STAGE}/DEBIAN" "${STAGE}/usr" "${STAGE}/usr/bin"
install -m 0755 "$BIN_PATH" "${STAGE}/usr/bin/termshare"
ln -s termshare "${STAGE}/usr/bin/kts"
ln -s termshare "${STAGE}/usr/bin/ktsssh"

INSTALLED_SIZE="$(du -sk "${STAGE}/usr" | awk '{print $1}')"

cat > "${STAGE}/DEBIAN/control" <<EOF
Package: ktsssh
Version: ${VERSION}
Section: net
Priority: optional
Architecture: ${ARCH}
Installed-Size: ${INSTALLED_SIZE}
Maintainer: KTS Host <support@ktshost.com>
Homepage: https://github.com/udayagravat371/ktshost
Description: Instant tmate-style terminal sharing over native SSH
 Share any terminal session with separate read-only and read-write SSH tokens.
 Run 'kts' to instantly share your shell with zero VPS setup, or use
 'termshare server' / 'termshare share' with your own self-hosted relay.
EOF
chmod 0644 "${STAGE}/DEBIAN/control"

OUT_FILE="${OUT_DIR}/ktsssh_${VERSION}_${ARCH}.deb"
dpkg-deb --root-owner-group --build "$STAGE" "$OUT_FILE" >/dev/null
echo "Built ${OUT_FILE}"
