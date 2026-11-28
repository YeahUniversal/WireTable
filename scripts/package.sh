#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

# Extract exact version and GitHub owner/repo from Cargo.toml
VERSION="$(grep -m1 '^version = ' Cargo.toml | sed -E 's/version = "([^"]+)"/\1/')"
REPO_URL="$(grep -m1 '^repository = ' Cargo.toml | sed -E 's/repository = "([^"]+)"/\1/')"
REPO_SLUG="${REPO_URL#https://github.com/}"
REPO_OWNER="${REPO_SLUG%%/*}"
REPO_NAME="${REPO_SLUG#*/}"

ARCH_UNAME="$(uname -m)"
case "$ARCH_UNAME" in
  x86_64)
    DEB_ARCH="amd64"
    APPIMAGE_ARCH="x86_64"
    ;;
  aarch64)
    DEB_ARCH="arm64"
    APPIMAGE_ARCH="aarch64"
    ;;
  *)
    echo "Unsupported architecture: $ARCH_UNAME" >&2
    exit 1
    ;;
esac

DIST_DIR="${ROOT_DIR}/dist"
# Stage packaging trees on native POSIX /tmp so permissions are strictly 0755/0644
# even when the repository resides on an NTFS/exFAT mount (e.g. 0777 fmask/dmask).
WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/wiretable-pkg.XXXXXX")"
TOOLS_DIR="${TMPDIR:-/tmp}/wiretable-build-tools"
ICONS_OUT="${WORK_DIR}/icons"
trap 'rm -rf "$WORK_DIR"' EXIT

mkdir -p "$DIST_DIR" "$TOOLS_DIR" "$ICONS_OUT"
chmod 0755 "$WORK_DIR" "$ICONS_OUT"

echo "═══════════════════════════════════════════════════════════════"
echo "  Packaging WireTable v${VERSION} (${REPO_OWNER}/${REPO_NAME})"
echo "  Architecture: ${ARCH_UNAME} (deb: ${DEB_ARCH}, AppImage: ${APPIMAGE_ARCH})"
echo "═══════════════════════════════════════════════════════════════"

echo "[1/5] Building optimized release binaries..."
cargo build --release --workspace

for bin in wiretable wiretabled wiretable-gui; do
  if command -v strip >/dev/null 2>&1; then
    strip --strip-unneeded "target/release/${bin}" 2>/dev/null || true
  fi
done

echo "[2/5] Generating application icons..."
python3 packaging/generate_icons.py "$ICONS_OUT"

# Stamp current version into desktop & AppStream templates
DESKTOP_RENDERED="${WORK_DIR}/wiretable.desktop"
sed -E "s/^X-AppImage-Version=.*/X-AppImage-Version=${VERSION}/" packaging/wiretable.desktop > "$DESKTOP_RENDERED"

if command -v desktop-file-validate >/dev/null 2>&1; then
  desktop-file-validate "$DESKTOP_RENDERED"
fi

# ─────────────────────────────────────────────────────────────────────────────
# 3. Build Debian Package (.deb)
# ─────────────────────────────────────────────────────────────────────────────
echo "[3/5] Assembling Debian package (.deb)..."
DEB_ROOT="${WORK_DIR}/deb-root"
mkdir -p \
  "${DEB_ROOT}/DEBIAN" \
  "${DEB_ROOT}/usr/bin" \
  "${DEB_ROOT}/usr/share/applications" \
  "${DEB_ROOT}/usr/share/metainfo" \
  "${DEB_ROOT}/usr/share/polkit-1/actions" \
  "${DEB_ROOT}/lib/systemd/system" \
  "${DEB_ROOT}/usr/share/icons/hicolor/64x64/apps" \
  "${DEB_ROOT}/usr/share/icons/hicolor/128x128/apps" \
  "${DEB_ROOT}/usr/share/icons/hicolor/256x256/apps" \
  "${DEB_ROOT}/usr/share/icons/hicolor/512x512/apps" \
  "${DEB_ROOT}/usr/share/icons/hicolor/scalable/apps"
find "$DEB_ROOT" -type d -exec chmod 0755 {} +

install -Dm755 target/release/wiretable     "${DEB_ROOT}/usr/bin/wiretable"
install -Dm755 target/release/wiretabled    "${DEB_ROOT}/usr/bin/wiretabled"
install -Dm755 target/release/wiretable-gui "${DEB_ROOT}/usr/bin/wiretable-gui"

install -Dm644 "$DESKTOP_RENDERED"                                    "${DEB_ROOT}/usr/share/applications/wiretable.desktop"
install -Dm644 packaging/io.github.yeahuniversal.WireTable.metainfo.xml "${DEB_ROOT}/usr/share/metainfo/io.github.yeahuniversal.WireTable.metainfo.xml"
install -Dm644 packaging/polkit/io.github.yeahuniversal.wiretable.policy "${DEB_ROOT}/usr/share/polkit-1/actions/io.github.yeahuniversal.wiretable.policy"
install -Dm644 packaging/systemd/wiretabled.service                   "${DEB_ROOT}/lib/systemd/system/wiretabled.service"

install -Dm644 "${ICONS_OUT}/wiretable-64.png"  "${DEB_ROOT}/usr/share/icons/hicolor/64x64/apps/wiretable.png"
install -Dm644 "${ICONS_OUT}/wiretable-128.png" "${DEB_ROOT}/usr/share/icons/hicolor/128x128/apps/wiretable.png"
install -Dm644 "${ICONS_OUT}/wiretable-256.png" "${DEB_ROOT}/usr/share/icons/hicolor/256x256/apps/wiretable.png"
install -Dm644 "${ICONS_OUT}/wiretable-512.png" "${DEB_ROOT}/usr/share/icons/hicolor/512x512/apps/wiretable.png"
install -Dm644 packaging/wiretable.svg          "${DEB_ROOT}/usr/share/icons/hicolor/scalable/apps/wiretable.svg"

INSTALLED_SIZE_KB="$(du -sk "${DEB_ROOT}/usr" "${DEB_ROOT}/lib" | awk '{s+=$1} END {print s}')"

cat > "${DEB_ROOT}/DEBIAN/control" <<EOF
Package: wiretable
Version: ${VERSION}
Section: net
Priority: optional
Architecture: ${DEB_ARCH}
Installed-Size: ${INSTALLED_SIZE_KB}
Depends: libc6, iproute2, nftables, wireguard-tools, pkexec | policykit-1, libgl1 | libegl1
Recommends: curl | wget, xdg-desktop-portal
Homepage: ${REPO_URL}
Maintainer: YeahUniversal <olegopana@gmail.com>
Description: WireGuard split-tunneling engine, CLI, and desktop GUI for Linux
 WireTable enables per-application, per-folder, and IP/CIDR split-tunneling
 for any standard WireGuard configuration (.conf) on Linux using unified
 cgroup v2, nftables socket marking, and policy routing.
 .
 Includes the wiretable-gui desktop interface, wiretable CLI, and wiretabled
 background daemon service.
EOF

cat > "${DEB_ROOT}/DEBIAN/postinst" <<'EOF'
#!/bin/sh
set -e

if [ "$1" = "configure" ]; then
    if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
        systemctl daemon-reload >/dev/null 2>&1 || true
        systemctl enable --now wiretabled.service >/dev/null 2>&1 || true
    fi
    if command -v update-desktop-database >/dev/null 2>&1; then
        update-desktop-database -q /usr/share/applications >/dev/null 2>&1 || true
    fi
    if command -v gtk-update-icon-cache >/dev/null 2>&1; then
        gtk-update-icon-cache -q -t -f /usr/share/icons/hicolor >/dev/null 2>&1 || true
    fi
fi

exit 0
EOF

cat > "${DEB_ROOT}/DEBIAN/prerm" <<'EOF'
#!/bin/sh
set -e

if [ "$1" = "remove" ] || [ "$1" = "purge" ]; then
    if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
        systemctl disable --now wiretabled.service >/dev/null 2>&1 || true
    fi
fi

exit 0
EOF

cat > "${DEB_ROOT}/DEBIAN/postrm" <<'EOF'
#!/bin/sh
set -e

if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
    systemctl daemon-reload >/dev/null 2>&1 || true
fi

exit 0
EOF

chmod 0755 "${DEB_ROOT}/DEBIAN/postinst" "${DEB_ROOT}/DEBIAN/prerm" "${DEB_ROOT}/DEBIAN/postrm"

(
  cd "$DEB_ROOT"
  find usr lib -type f -exec md5sum {} + > DEBIAN/md5sums
)

DEB_FILE="${DIST_DIR}/wiretable_${VERSION}_${DEB_ARCH}.deb"
dpkg-deb --build --root-owner-group "$DEB_ROOT" "$DEB_FILE"

# ─────────────────────────────────────────────────────────────────────────────
# 4. Build Portable AppImage + Gear Lever .zsync Update Metadata
# ─────────────────────────────────────────────────────────────────────────────
echo "[4/5] Building AppImage + Gear Lever zsync delta metadata..."
APPDIR="${WORK_DIR}/WireTable.AppDir"
mkdir -p \
  "${APPDIR}/usr/bin" \
  "${APPDIR}/usr/share/applications" \
  "${APPDIR}/usr/share/metainfo" \
  "${APPDIR}/usr/share/icons/hicolor/256x256/apps" \
  "${APPDIR}/usr/share/icons/hicolor/512x512/apps" \
  "${APPDIR}/usr/share/icons/hicolor/scalable/apps"
find "$APPDIR" -type d -exec chmod 0755 {} +

install -Dm755 packaging/AppRun             "${APPDIR}/AppRun"
install -Dm755 target/release/wiretable     "${APPDIR}/usr/bin/wiretable"
install -Dm755 target/release/wiretabled    "${APPDIR}/usr/bin/wiretabled"
install -Dm755 target/release/wiretable-gui "${APPDIR}/usr/bin/wiretable-gui"

install -Dm644 "$DESKTOP_RENDERED"          "${APPDIR}/wiretable.desktop"
install -Dm644 "$DESKTOP_RENDERED"          "${APPDIR}/usr/share/applications/wiretable.desktop"
install -Dm644 "${ICONS_OUT}/wiretable-256.png" "${APPDIR}/wiretable.png"
install -Dm644 "${ICONS_OUT}/wiretable-256.png" "${APPDIR}/.DirIcon"
install -Dm644 "${ICONS_OUT}/wiretable-256.png" "${APPDIR}/usr/share/icons/hicolor/256x256/apps/wiretable.png"
install -Dm644 "${ICONS_OUT}/wiretable-512.png" "${APPDIR}/usr/share/icons/hicolor/512x512/apps/wiretable.png"
install -Dm644 packaging/wiretable.svg          "${APPDIR}/usr/share/icons/hicolor/scalable/apps/wiretable.svg"
install -Dm644 packaging/io.github.yeahuniversal.WireTable.metainfo.xml \
  "${APPDIR}/usr/share/metainfo/io.github.yeahuniversal.WireTable.metainfo.xml"

APPIMAGETOOL_BIN=""
if command -v appimagetool >/dev/null 2>&1; then
  APPIMAGETOOL_BIN="$(command -v appimagetool)"
else
  CACHED_APPIMAGETOOL="${TOOLS_DIR}/appimagetool-${APPIMAGE_ARCH}.AppImage"
  if [ ! -x "$CACHED_APPIMAGETOOL" ]; then
    echo "  -> Downloading official appimagetool (${APPIMAGE_ARCH})..."
    curl -fsSL -o "$CACHED_APPIMAGETOOL" \
      "https://github.com/AppImage/appimagetool/releases/download/continuous/appimagetool-${APPIMAGE_ARCH}.AppImage"
    chmod +x "$CACHED_APPIMAGETOOL"
  fi
  APPIMAGETOOL_BIN="$CACHED_APPIMAGETOOL"
fi

APPIMAGE_NAME="WireTable-${VERSION}-${APPIMAGE_ARCH}.AppImage"
APPIMAGE_PATH="${DIST_DIR}/${APPIMAGE_NAME}"
ZSYNC_PATH="${APPIMAGE_PATH}.zsync"
UPDATE_INFO="gh-releases-zsync|${REPO_OWNER}|${REPO_NAME}|latest|WireTable-*-${APPIMAGE_ARCH}.AppImage.zsync"

rm -f "$APPIMAGE_PATH" "$ZSYNC_PATH"

(
  cd "$DIST_DIR"
  ARCH="$APPIMAGE_ARCH" APPIMAGE_EXTRACT_AND_RUN=1 \
    "$APPIMAGETOOL_BIN" -n -u "$UPDATE_INFO" "$APPDIR" "$APPIMAGE_NAME"
)

# Ensure .zsync exists even if host didn't have zsyncmake installed
if [ ! -f "$ZSYNC_PATH" ]; then
  if command -v zsyncmake >/dev/null 2>&1; then
    (
      cd "$DIST_DIR"
      zsyncmake -u "$APPIMAGE_NAME" -o "${APPIMAGE_NAME}.zsync" "$APPIMAGE_NAME"
    )
  else
    python3 packaging/generate_zsync.py "$APPIMAGE_PATH" "$ZSYNC_PATH"
  fi
fi

# ─────────────────────────────────────────────────────────────────────────────
# 5. Generate SHA-256 Checksums
# ─────────────────────────────────────────────────────────────────────────────
echo "[5/5] Writing SHA256SUMS..."
(
  cd "$DIST_DIR"
  sha256sum \
    "$(basename "$DEB_FILE")" \
    "$APPIMAGE_NAME" \
    "${APPIMAGE_NAME}.zsync" > SHA256SUMS
)

echo ""
echo "✔ Release artifacts successfully built in ${DIST_DIR}/:"
ls -lh "$DEB_FILE" "$APPIMAGE_PATH" "$ZSYNC_PATH" "${DIST_DIR}/SHA256SUMS"
